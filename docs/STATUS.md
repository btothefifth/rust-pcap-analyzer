# Status

This is the only status page. It says what works today, what is being changed,
and what is not done. [Is it ready for production?](product/READINESS.md) gives the decision for
each use and what is missing for it. [What is still open](product/OUTSTANDING.md) lists the known
faults, limits and missing pieces, with a next step for each. Dated reviews and receipts from earlier work are in
[`archive/2026/`](archive/2026/); they describe past states of the code.

The [product roadmap](product/product-strategy-and-local-first-roadmap.pdf)
sets out the intended workflow. This page records its current limits.

## Capture and protocol scope

[Live recording](product/LIVE_CAPTURE.md) uses an optional provider and
the ordinary event stream. The
[live log](product/LIVE_CAPTURE.md#watch-events-in-another-terminal) follows
provisional events and verifies the completed recording. A separate
[preview](product/LIVE_CAPTURE.md#inspect-a-quiet-session) can show a
provisional reading of a captured prefix while recording continues.
[Network services](streaming/NETWORK_SERVICES.md),
[DNS](streaming/DNS.md), [HTTP/1](streaming/HTTP.md), [TLS](streaming/TLS.md)
and the [product field profiles](product/PROTOCOLS.md) describe the wire
subsets. A registry entry, a successful fixture or an external decoder
comparison does not certify a complete standard. See the
[protocol matrix](PROTOCOL_MATRIX.md) for which readers run on which path.

The [offline decoder comparison](product/SERVICE_FIELDS.md#compare-decoded-fields)
checks 1,049 frame and field pairs against TShark. It covers 46 of the 47
capture protocol names in the matrix plus [ICMPv6 Neighbor Discovery](streaming/NEIGHBOR_DISCOVERY.md).
The count treats RTP and RTCP as one matrix row. The comparisons include
application, media and industrial link frames.

MELSEC 3E lacks a matching reference reader here. In addition to the
[field tests](../crates/product/tests/it/industrial_fields.rs), a
[recorder and watcher test](../tools/tests/test_live.py) checks the M100
bit and word reads from the [Mitsubishi SLMP Reference Manual, §5.2](https://dl.mitsubishielectric.com/dl/fa/document/manual/plc/sh080956eng/sh080956engn.pdf#page=50).
It uses synthetic transport headers and a file-backed provider. The two
standalone rows, ISO COTP and Zigbee, have separate input and field-range
tests. Live endpoint interoperability and untested clauses remain open.

[Protocol statistics and display filters](product/DISPLAY_FILTERS.md) cover the local
workbench, including where it differs from Wireshark, Arkime and Zeek.

## What works

Checked by `python3 scripts/check.py full` on the current tree (see
[CONTRIBUTING](../CONTRIBUTING.md)); the pinned command-line outputs are in
`golden/`.

- **Capture reading.** Classic PCAP and PCAPNG, strict and salvage modes, exact
  timestamps, a sidecar packet index, and a deterministic PCAP writer.
- **Snapshot analysis** (`pcap-evidence`). Link, VLAN, IPv4/IPv6, tunnel and
  fragment decoding, bounded TCP reassembly with explicit gaps and conflicts,
  DNP3, Modbus/TCP and IEC 60870-5-104 semantics with request/response
  correlation, and a JSON report whose values point back to source byte spans.
- **Streaming analysis** (`pcap-stream`). The same decoding over a reader with
  bounded memory, emitting an NDJSON event log with coverage statements.
- **History** (`pcap-history`, `pcap-evidence-history-app`). An on-disk TCP
  journal with generations, range queries and protocol continuation over a
  stored range.
- **Product analysis** (`pcap-product`, `pcap-depth`). Additional industrial and
  IT protocol decoders, NDJSON and TLV outputs, and BGP: captured sessions, MRT
  and BMP import into sealed stores, replay, query, policy, changes,
  expectations and association. Protocol coverage is listed in
  [PROTOCOL_MATRIX](PROTOCOL_MATRIX.md) and [product/PROTOCOLS](product/PROTOCOLS.md).
- **Session index** (`pcap-index`). One record per TCP generation, UDP, ICMP
  or SCTP session of one sealed capture, with stable identities, the frames of
  each and the frames in none, a sealed per-record range index, and a receipt;
  published all or nothing under explicit budgets
  ([index contract](index/CONTRACT.md)). TCP sessions follow the tracker's
  generation decisions, measured over each direction's extent (its first byte
  to its advancing frontier) so a long connection stays one session and a late
  retransmission is never a later generation's; tests compare the two packet
  by packet. A bounded prefix probe suggests candidates for replay.
  A published run is verified file by file against its receipt before it is
  reused, and a killed build is recovered by the next. A reader checks every
  entry of a range index, not only its seal, and verification reports an
  unreadable, short or changed source apart. A [declared chain](index/CHAIN.md)
  carries session identities across sealed files, records gaps and can
  rebuild a late suffix without changing the earlier revision.
- **Transaction evidence** ([`pcap-bundle`](bundle/CONTRACT.md)). Inspect Modbus
  and DNP3 fields, conflicts and pairing decisions in the desktop or CLI.
  Optional [Modbus register maps](product/MODBUS_TCP.md#operator-register-maps)
  add readings with explicit device scope, validity and source references.
- **Process timeline** ([guide](product/PROCESS_TIMELINE.md)). Compare
  mapped Modbus values, acknowledgements and later reports. Physical
  effects remain unverified.
- **Communication topology** ([guide](product/TOPOLOGY.md)). Inspect
  observed endpoints and contributing sessions. Asset associations are
  versioned operator assertions. Physical wiring remains unknown.
- **[Packet inspector](product/GUI.md)**. Filter a packet list by time,
  protocol, endpoints or session. Follow a field to its captured bytes
  and a frame to its native observations. The headed browser test passed
  on KDE Plasma with Wayland. Other desktops remain unverified.
- **Capture quality** ([guide](product/QUALITY.md)). The desktop and CLI
  distinguish reconciled counts, measured gaps, inferred loss and unknown
  extents. Verified live directory imports preserve interface counters per
  recording, separately from inferred loss.
- **Register search** ([walkthrough](search/TRANSACTIONS.md)). The local
  workspace can search read and write items, or whole requests with their
  outcome, with explicit coverage and open the original evidence. A reply that could belong
  to another request is marked as a [candidate](search/TRANSACTIONS.md#how-sure-a-reply-is) here, in
  the timeline, in answers and in baselines. External search parity is unverified.
- **Point search** ([guide](search/POINTS.md)). The local workspace can search the values, states and commands
  of DNP3 and IEC 104 stations by station, point, value, quality and outcome. What the decoder reads in each kind of
  object agrees with TShark in captures made for that test. Traffic of real stations was not compared.
- **Other ports.** Devices that do not use port 502, 20000 or 2404 are decoded like others once the workspace or
  the recorder [names their ports](product/INVESTIGATOR.md#devices-on-other-ports).
- **Local replay** ([jobs](product/replay-jobs.md)). Reuse a committed
  analysis when its inputs match and compare old and new interpretations
  against the same packet bytes.
- **Portable evidence** ([case packages](cases/PACKAGES.md)). Export selected
  sessions or references, verify their dependencies without a search catalog
  and reproduce stored findings with matching local executables.
- **Offline investigation workspace** ([demo](product/INVESTIGATOR.md)).
  Import captures or rotations, pin search results across refreshes, and
  inspect field witnesses through the CLI or local desktop server.
- **Following a recorder** ([guide](product/RECORDER.md), [measurements](#following-a-recorder)).
  Import each file of a recorder when it is finished, decode Modbus, DNP3 and IEC 104 in advance, and show what is
  missing, refused, late or lost. Search sessions meanwhile. Tested with synthetic traffic, also
  written by `dumpcap`, and with no real network. Two ports with one direction each are joined if the description
  [declares the line](product/RECORDER.md#a-line-on-two-ports). That was tried with synthetic files only.
- **Rotated session walkthrough** ([commands and expected bytes](product/ROTATED_SESSION.md)).
  The offline examples cover two protocols, remapped interfaces, a missing
  member and replay across a ledger cut.
- **[Desktop storage](product/PORTABLE_STORAGE.md).** Quick, progressive
  and compact jobs are opt-in. The mixed fixture completed under the
  original 768 MiB allowance with compact blocks. The legacy worker hit
  the SQLite page limit. Quick and progressive support provisional
  packet inspection and verified ledger pages. Five offline builds
  each took under three seconds. Ten browser trials showed the first
  packet within 224 ms. Four concurrent readers agreed during decode
  and after sealing on synthetic inputs up to 18 MB. The 1 GiB source
  ceiling remains untested. The [shared worker](product/SHARED.md) passed
  loopback service replacement and restoration into an empty PostgreSQL
  cluster with the original versioned object storage. Managed failover,
  independent object recovery, actual costs and capacity remain open.

- **Workspace session queries** ([guide and measurements](search/SESSION_QUERIES.md)).
  Filter, sort, group and page sessions across pinned inputs using SQLite.
  The [session explorer](product/GUI.md#explore-sessions-across-files) uses the same query API.
  The 14,668-session workload matched DuckDB/Parquet, ClickHouse and OpenSearch
  after reopening. These adapters are experiments. [ADR 0005](adr/0005-query-storage.md)
  keeps the desktop independent of a server.
- **Local session search** ([`pcap-search`](search/CONTRACT.md)). The native
  catalog publishes atomic views of committed rotations, verifies source
  migrations and keeps historical packet exports available after compaction.
  [Follow sealed files](product/ROTATION_REHEARSAL.md#follow-a-growing-directory) with recorder credit and restart recovery.
  Bound a spool drain with `--batch-members` and share verification across
  queries at one pin with `--next-query`.
  The [loopback service rehearsal](product/SERVICES.md) verified 45 search
  documents and restored 147 objects with OpenSearch 2.19.3 and SeaweedFS
  4.57, including recovery in replacement containers. Operator deployment
  and authentication remain open.
- **Session export and replay** ([`pcap-session`](export/CONTRACT.md)).
  Extract verified records from one run or a declared rotation. Replay joins
  remapped interfaces and preserves original packet and field coordinates.
- **Investigation extensions.** Compare [saved Arkime](product/ARKIME.md)
  and [Zeek](product/ZEEK.md) data and [import observations](product/INTEROP.md).
  Against the expected output of their own test suites, 695 of 730 Arkime
  sessions and all 16 Zeek connections matched. So did every Modbus message
  of Zeek's two captures with lost segments. Neither tool was run.
  [Baselines](product/BASELINES.md) compare two times at one capture point for
  new clients, new functions, write bursts and values out of range, across
  separate files or a rotation. They name uncovered time and connections, or
  parts of long connections, that were not read.
  [Sensor comparison](product/SENSORS.md) matches packets, segments, Modbus
  messages and sessions of up to eight capture points. It names the sensor
  without a match and what limits that answer. Measured on synthetic captures up
  to 40,000 packets or 10,000 polls for each sensor. Real clocks, address
  translation and citing sessions without Modbus remain open.
  In the desktop, [find register reads and writes](search/TRANSACTIONS.md#search-in-the-desktop)
  by device, address, value, outcome and time, name devices, and
  [list what was written before a shutdown](product/QUESTIONS.md). Fixed rules
  write that answer. No model is included. Python hosts can
  [supply their own](product/QUESTIONS.md#supply-your-own-question-adapter).
  The [offline demo and migration rehearsal](product/DEPLOYMENT.md) use
  synthetic workspaces. A [movable desktop](product/DEPLOYMENT.md#stage-a-movable-desktop)
  reproduced a replay from a fresh home directory. The [pilot kit](product/PILOT.md)
  prepares four inputs for a separate human trial.
- **C ABI** (`pcap-evidence-ffi`) over snapshot analysis, with a linked C test.

## Open work

The architecture refactor is complete; its plan is archived at
[`archive/2026/implementation/ARCHITECTURE_PLAN.md`](archive/2026/implementation/ARCHITECTURE_PLAN.md),
and the fixes made since are in the [CHANGELOG](../CHANGELOG.md).

- The schema gate now exercises the v5 BGP association report with a
  store containing session events and no route updates. Library-only ids
  use pinned samples and the two Python-only ids use test vectors. Most
  [output-derived schemas](schemas/README.md) still make variant-specific
  fields optional. BGP pipeline receipts and DNP3 file reconciliation now
  distinguish their variants. Open protocol data gets the integer check.

## Measured

**Arkime and Zeek.** Offline runs on 22 local inputs and nine public
Zeek traces agreed on packet totals for 301 of 307 transport tuples.
See the [measurements, exceptions and capture design](product/OBSERVERS.md).
On the mixed file, all 13,152 packets matched in order within each
session across native exports and a local Arkime Viewer. A larger mixed
replay covered 200,266 packets, 961 native sessions and 1,019 Viewer
documents. The [rotating-file rehearsal](product/ROTATION_REHEARSAL.md)
measured seal-to-search delay and backlog recovery through a restart.
The [live recorder](product/LIVE_CAPTURE.md) and the
[recording importer](product/LIVE_IMPORT.md) check the source and event chain.
The recorder passed an isolated Linux loopback
check. DNS and a Modbus read mapping were visible before the receipt. Saved
events matched offline replay byte for byte and the session index reopened.
This is separate from the standalone C helper's denial test and from a
sustained capture rate measurement.

**Fuzzing.** All 18 libFuzzer targets ran for one hour each with
AddressSanitizer, debug assertions and overflow checks: 1.02 billion inputs,
no crash, timeout or leak. The minimized corpus (10,882 inputs) is checked in
as `fuzz/corpus.tar.gz`, and the `fuzz-replay` gate step runs every input. Edge
counts per target are in [fuzz/README](../fuzz/README.md); source-level
coverage was not measured.

**Comparison with tshark** (`tools/compare_tshark.py`), on public captures
kept outside this repository. Frame count, captured and original length,
exact timestamps, addresses and ports agree on all of them, as do these
fields:

| Protocol | Fields | Captures | Compared |
|---|---|---|---|
| BGP, BGPsec, BMP, DNP3, Modbus/TCP | message types; DNP3 function and addresses; Modbus transaction, unit and function | Wireshark wiki samples; `automayt/ICS-pcap` | about 1,700 frames |
| IEC 104 | APCI format, ASDU type and cause, information object addresses | Wireshark wiki `iec104.pcap`, `IEC104_SQ.pcapng` | 119 APCI, 95 ASDUs, 239 objects |
| S7 | ROSCTR, PDU reference, function | Wireshark wiki `s7comm_*` (2) | 160 PDUs |
| MMS | invoke id | Wireshark wiki `mms.pcap` | 46 PDUs |
| EtherNet/IP and CIP | command, session handle, status; CIP services | `automayt/ICS-pcap` `talabor1_1.pcap` | 146 envelopes, 416 services |
| OPC UA | message type, chunk type, channel id | `wireshark/wireshark` test captures `opcua-abort-message.pcapng`, `opcua_none.pcapng` | 63 chunks |
| GOOSE | APPID, stNum, sqNum, gocbRef, confRev | `ITI/ICS-Security-Tools` `GOOSE.pcap` | 8 frames |

Modbus agrees except on frames of a connection opened from port 502, which
tshark does not dissect and this tool decodes by its port rule. tshark needs
`--tshark-decode-as` to dissect OPC UA on the ports these captures use. The
comparator skips the pcapng Custom Blocks that tshark lists as frames. The
comparison found the depth-sink window bug and the COTP, ISO session and CIP
gaps fixed in the [CHANGELOG](../CHANGELOG.md).

**Comparison with mrtparse 2.2.0** (`tools/research/bgp_compare.py`), on two
RIPE RIS rrc00 files: one 15-minute BGP4MP updates file, and the first 89 MB
of a TABLE_DUMP_V2 full table dump (the RIB prefix below; only the first
12 MB of the compressed dump was downloaded). The RIB prefix agrees on all
1,144 comparable fields in five windows, with no disagreement. The updates
file starts mid-session, so by default every UPDATE is quarantined and nothing
is comparable; under `--session-context mrt-subtype`, on the first 5,249
records, 1,523 fields agree and 5 disagree, all five a treat-as-withdraw for
NEXT_HOP 0.0.0.0 (RFC 7606) where mrtparse reports the wire announcement.
Fields outside the adapter's coverage are not compared.

**Throughput and memory** (`scripts/bench.py`), on one core of a 32-core
Linux x86-64 machine, with a synthetic capture of interleaved Modbus/TCP,
DNP3, IEC 104 and BGP sessions plus DNS; output was counted and discarded.
MiB/s is the range of two runs on an idle machine; the earlier figure, before
the encoding changes and before IEC 104 was decoded, is in brackets. Decoding
IEC 104 adds about a fifth to the output:

| Command | Input | MiB/s | Peak RSS | Output per input byte |
|---|---|---|---|---|
| `pcap-evidence analyze` | 8 MiB | 4.2 (3.6) | 574 MiB | 55 (45) |
| `pcap-stream analyze` | 8 / 32 MiB | 1.3 to 1.4 (1.2) | 36 / 41 MiB | 79 (67) |
| `pcap-product analyze` | 8 / 32 MiB | 1.1 to 1.2 (1.1) | 36 / 41 MiB | 81 (71) |
| `pcap-depth analyze` | 8 / 32 MiB | 0.8 (0.7) | 41 / 44 MiB | 100 (91) |
| `pcap-depth bgp import-mrt-stream` | 27 / 89 MB RIS | 81 / 113 | under 4 MiB | |
| `pcap-depth bgp chronology` | 89 MB RIS RIB | 1.9 (1.6) | under 6 MiB | 42 |

The streaming commands keep memory flat as the input grows. The time is CPU
in the semantic decoders, which give every field its own evidence: on
single-protocol captures DNP3 runs at 0.6 MiB/s and Modbus at 1.1 MiB/s, while
traffic the stream engine only reassembles runs at 5 to 6 MiB/s. A 256 MiB
`pcap-product` run stopped at the benchmark's 16 GiB output limit, at 41 MiB
peak RSS, so it has no throughput figure.
The small benchmark checks memory, exit status and minimum output size
for the full report paths. Session indexing has separate output limits.

These figures decide against an on-disk BGP query index for now: the limits
below bind long before query cost does.

## Local sealed-file indexing and session replay

On Linux x86-64, AMD Ryzen AI Max+ PRO 495, release binaries, GNU time
measuring a fresh process for each phase, local files and warm filesystem
cache. Two runs per input. This was a development machine with other work
in progress. The mixed fixture interleaves industrial protocols, BGP and DNS.
The small and large fixtures use UDP, with 60-byte or 1,442-byte Ethernet
frames and some 60-byte unassigned frames. The sorter had 384 KiB, the
ledger had 4,096 slots and the work limit was 512 MiB. Temporary runs were
removed between measurements.

| Input (MiB) | MiB/s | Thousands of packets/s | Peak RSS (KiB) | Published MiB | Spill MiB each way | Peak work MiB | B/packet | B/input B |
|---|---|---|---|---|---|---|---|---|
| Mixed 4 | 30.4–30.7 | 382–385 | 4232–4772 | 3.90 | 2.30 | 5.23 | 80.6 | 0.96 |
| Small 1 | 29.0–29.3 | 400–405 | 3708–3736 | 1.26 | 0.60 | 1.63 | 94.7 | 1.25 |
| Small 4 | 31.6–32.0 | 436–441 | 3988–4048 | 4.99 | 2.55 | 6.45 | 94.7 | 1.25 |
| Small 64 | 29.5–30.1 | 407–415 | 4792–4796 | 79.89 | 72.50 | 103.26 | 94.9 | 1.25 |
| Large 1 | 124–132 | 99–105 | 3012–3536 | 0.09 | 0 | 0.09 | 95.8 | 0.07 |
| Large 4 | 142–149 | 115–121 | 3208–3536 | 0.32 | 0.06 | 0.32 | 94.9 | 0.07 |

For context, the full stream event log above takes about 79 bytes per
input byte. The session index omits that event detail. Index build
`--measure-work` prints counters on stderr. The gate compares sealed files
with and without measurement. Spill counts include intermediate merges.
Each completed run is consumed once, so the read volume is inferred.
Peak work counts charged file bytes, excluding the input, filesystem overhead
and cache. The gate checks counts and a size bound for each generated index.
Allow 256 bytes of framing, 71 for one metadata entry, 64 per packet, 8 per
assigned frame, 512 per unassigned row, 1,536 per mixed session or 1,152
per UDP session, and 4,096 for the receipt.

| Source (4 MiB) | Session packets | Export ms | Analysis ms | Max RSS of either phase (KiB) |
|---|---|---|---|---|
| Mixed | 198 | 38.1–38.2 | 14.1–14.9 | 12764–13028 |
| Small | 8 | 40.3–45.0 | 2.0–2.2 | 3876–3912 |
| Small | 32 | 41.1–42.6 | 2.2–2.7 | 3932–4140 |
| Small | 128 | 41.2–45.2 | 3.0–3.4 | 4644–4672 |
| Large | 8 | 3.6–4.1 | 0.9–1.3 | 4036–4140 |
| Large | 32 | 4.0–4.1 | 1.7–2.8 | 3828–3932 |
| Large | 128 | 4.8–5.1 | 3.7 | 4900–4912 |

To repeat the longer checks run the following with a new scratch directory.

```sh
python3 -m scripts.bench index-scale --bin target/release --scratch out/index-scale
```

With a 256-session ledger, explicit ledger cuts and 2 MiB sort budget,
all three sorts spilled at 16, 32 and 64 MiB. With compact payload slots
and a shared merge read budget, three series of seven trials per size gave
the following maximum RSS in KiB. Spread is the difference between the
highest and lowest maxima divided by the highest.

| Series | 16 MiB | 32 MiB | 64 MiB | Spread |
|---|---:|---:|---:|---:|
| 1 | 5596 | 5532 | 5536 | 1.1% |
| 2 | 5508 | 5984 | 5804 | 8.0% |
| 3 | 5880 | 6068 | 6300 | 6.7% |

**Memory target.** Keep 5% as an investigation threshold for growth in
peak live heap after the workload has reached steady state. Treat
maximum RSS as a separate operational signal. The original maximum-RSS
criterion remains open. No process limit was raised. The
[memory bounds](index/CONTRACT.md#memory) include session counts whose
byte cost depends on scope. The small CI workload still checks a 10 MiB
RSS ceiling for the indexer. A [separate pressure study](product/PRESSURE.md)
measured 39.6% less cumulative heap allocation on the 64 MiB case after
the index changes and quantified the cost of concurrent fragment sets.

After buffering source reads, glibc memory usage instrumentation on
the index executable alone reported the following heap peaks. Independent
runs sampled anonymous RSS from Linux `smaps_rollup` roughly every 5 ms.
Each RSS value is the median of three sampled high-water marks. Sampling
can miss short peaks. Neither series includes files in the OS page cache
outside the process.

| Small input MiB | Requested heap peak in bytes | Anonymous RSS KiB |
|---|---:|---:|
| 16 | 1,965,472 | 2,632 |
| 24 | 2,218,211 | 2,876 |
| 32 | 2,218,211 | 2,948 |
| 48 | 2,218,211 | 2,944 |
| 64 | 2,218,211 | 2,768 |
| 96 | 2,218,211 | 2,832 |
| 120 | 2,218,212 | 3,384 |

Spilling all three sorts at 16 MiB did not exercise the later peak.
At 96 MiB the row sort also wrote intermediate runs. From 24 through
120 MiB the requested peak varied by one byte. The resident footprint
still varied. The extended scale run gave seven-trial RSS maxima of
6,104, 6,388, 6,136 and 6,324 KiB at 16, 32, 64 and 96 MiB, a 4.4%
spread. Yet at 32 MiB alone the peaks ranged from 4,832 to 6,388 KiB.
A single passing series is weak evidence of repeatability.
Cumulative requested allocation reached 1.38 GB on the
64 MiB case. Investigate allocator retention and short-lived packet
allocations separately before attributing RSS drift to live state.
Repeat on high-cardinality, fragmented and deeply scoped captures before
generalizing. The opt-in scale command retains the ramp-up point and
now includes 96 MiB.

**Pinned search and replay at scale.** On the same Linux x86-64 host,
three trials per build and size used identical release build flags,
rotated build order and fresh catalogs. The synthetic file contains
one nine-frame Modbus exchange and UDP sessions of up to 4096 packets
each. We left OS caches alone. All seven operation output digests
agreed between builds and trials at each size. The table gives medians
on ten million packets. Earlier measurements included a polling delay.

| Build | Ingest s | System CPU s on ingest | Read calls on ingest | First search ms | Repeat ms | Export nine frames s |
|---|---:|---:|---:|---:|---:|---:|
| Before combined range verification and compact sort buffers | 35.37 | 4.09 | 20,212,709 | 62.5 | 55.2 | 6.16 |
| Combined verification and compact buffers | 35.63 | 4.33 | 20,679,253 | 64.2 | 60.2 | 3.37 |
| Plus buffered capture input | 32.14 | 1.91 | 690,848 | 62.9 | 59.0 | 3.36 |

The smaller merge cache coincided with more reads. The much larger
cost was already present. Reading a record header and body separately
required about two system calls per packet. A 64 KiB reader above the
byte-limited hasher now batches those reads. The extra live heap measured
exactly 65,536 bytes at 16, 32 and 64 MiB. Ingest peak RSS at ten million
packets was 20,096 KiB and median replay took 4.8 ms. At one million,
ingest read calls fell from 2,028,735 to 29,893. Host load varied sharply
during the smaller trials. Treat timings as local observations.
Combined verification still saves about 640 MB of logical reads per
ten-million-packet export.

**Search timing.** In 30 more pinned queries against a compact 2,443-session
catalog, a second thread watched a Linux process descriptor for child exit.
Median exit time was 66.0 ms. The Python timed wait reported 114.4 ms on
those same queries. It polls in intervals up to 50 ms on this host.
The benchmark now blocks on exit and leaves enforcement to GNU timeout.
It records child user and system CPU time separately from elapsed time.
The previous 64 to 114 ms difference is not evidence of a corresponding
search regression. A fresh query still reads and verifies the entire
visible projection before applying the transport filter, about 4.16 MB
and 119 reads here even for one result. The nearest-rank p95 of three
trials is only the maximum.

**Session count changes search cost.** With 2,451 packets, 186,287
source bytes and one TCP result held fixed, we changed only the UDP
source distribution. Median first-query logical reads rose from 44,768
bytes at two sessions to 502,731 at 246 and 4,622,418 at 2,443.
Median wall time rose from 9.6 to 25.2 to 73.5 ms in three trials per
shape on a shared host. This is a separate scaling cost from wait
overhead. A [selective reader](search/CONTRACT.md#selective-query-cost) now avoids
retaining excluded session summaries while retaining full verification. On the
2,443-session case, paired median times fell from 73.6 to 64.5 ms. Logical
read volume still scales with the visible catalog.

Build the workspace binaries in release mode. Use Linux with procfs, GNU
time, timeout, prlimit and over 6 GiB of free scratch. Set EXTERNAL_BYTES
to the measured project storage outside the checkout and binary tree.
Each child has a 512 MiB address-space limit and a 235-second timeout.

```sh
scratch=$(mktemp -d)
python3 -B -m scripts.bench_scale --bin target/release --scratch "$scratch" --external-bytes "$EXTERNAL_BYTES"
rmdir "$scratch"
```

GNU gprofng sampled six 16 MiB small index builds and fourteen long UDP
replays. The top exclusive index samples were SHA-256 compression, a libc
routine, ordered map removal, a second libc routine and heap removal.
Replay samples led with libc, iterator advancement, allocation, packet
references and integer formatting. Only 30 and 14 ms respectively were
attributed. Treat these as leads for a longer profile.

**Deployment decision.** No go for a live deployment. Seal-to-search p95
and member backlog still need a representative writer and a lag target.
At 29 MiB/s a 12 GB file would take about 395 seconds just to index.
That fits a 1,800-second batch window on paper, before transfer and
publication. At a hypothetical 1 Gbit/s peak with twofold headroom the
planning estimate is nine cores. Each chain advances serially, so this
arithmetic assumes independent chains and needs a parallel measurement.

## Large captures in the Investigator

One import takes 1 GiB of captures and 65,536 connections. These runs drove the
desktop server over HTTP with release binaries on the host above. The captures are
synthetic: Modbus connections that poll 10 registers, and other TCP traffic for
60% of the bytes. They measure one machine and no real traffic.

| Capture | Import | First quality view and topology | One device, decoded for the first time |
|---|---:|---|---|
| 128 MiB, 703,000 packets | 2.0 s | 8.6 s together | 10,702 polls in 32 parts, about 65 s |
| 512 MiB, 2.8 million packets, 152 devices | 7.6 s | 30.2 s together | 21,404 polls in 63 parts, about 160 s |
| 1,000 MiB, 5.5 million packets, 10,679 connections, one file | 15 s | topology 1.3 s, quality refused | 16 of 123 parts each minute |
| The same in 8 rotated files | 51 s | topology 1.8 s, quality refused | 19 to 20 of 123 parts each minute |

- A device that is already decoded is searched in 1.3 to 2.3 s. Opening one of its
  transactions in the 1,000 MiB capture took 4 s.
- Decoding is the slow step, at 170 polls per second in the small capture and 90 to 115
  in the large one. Decoding every poll of the 1,000 MiB capture would take hours. One
  device and a period of time does not.
- One search considers at most 4,096 connections or parts. The 1,000 MiB capture has
  15,557. A search without a device stops there after 17 s and says so.
- The server used up to 662 MB of memory.
- The quality view, the timeline and an evidence export with `quality` take at most
  4,096 connections.

### A rotation imported file by file

A recorder closes a file, and the workspace imports it into the
[store of its rotation](adr/0006-rotation-store.md). These runs used the command
interface with release binaries on the same host. All captures are synthetic Modbus
polls.

40 files of 33.3 MB each, 1.33 GB, 1,184,000 polls, 48 connections that go on through
all files:

| Step | Time |
|---|---:|
| Import of one file | 0.8 s for the first, 1.1 to 1.2 s later |
| Refresh | 0.03 s for the first, 0.09 s for the last |
| First query in a new process, and the next | 0.22 s, 0.08 s |
| Quality view of all files after each import, 1, 8 and 32 files | 0.1 s, 0.2 s, 0.7 s |
| One device in 20 s of traffic, first and last snapshot | 5.8 s, 9.3 s |
| `verify-workspace` | 1.5 s |
| Backup of all 40 snapshots | 27 s |

The workspace took 1.17 times the captures. Python used up to 487 MB of memory.

1,024 files of 34 KB each, with 200 polls in 4 connections of their own:

| Files | Import | Refresh | Query |
|---:|---:|---:|---:|
| 256 | 0.74 s | 0.43 s | 0.31 s |
| 512 | 1.28 s | 0.81 s | 0.59 s |
| 1,024 | 2.76 s | 1.68 s | 1.24 s |

- An import, a refresh and a query each take 1 to 3 ms longer for every file that
  is already there. The number of connections counts too. With new connections in
  every file, an import went from 0.5 to 1.3 s over 24 files.
- Opening a snapshot of 1,000 files looks at the names and sizes of all 12,000 files of the index and the captures, to
  [find damage](product/DEPLOYMENT.md#when-a-stored-file-is-damaged). That takes 0.18 s if the process has read the
  index before, on a computer that was busy with other work. `status` looks at them too: 0.27 s, or 0.6 s in a new process.
- **A rotation is full at 65,536 pairs of a connection and a file.** 48 connections that
  stay open reach that after 1,365 files, but 1,000 new ones in each file after 33. The
  next import then fails with `import_sessions`, and the capture needs a new rotation.
- The index of a file keeps about 350 bytes for every connection that it still
  follows, also for those of earlier files.
- Files this small take 3.1 times their captures. Large ones come close to 1.2 times.
- Making the search catalog of 1,024 small files again took 49 s. That happens after a
  restore or if the catalog is damaged.
- A connection is decoded with the [files that it follows from](export/CONTRACT.md), so
  the length of the rotation does not count. With 400 files the last snapshot decoded a
  connection of 50 polls in about 0.4 s, as the first one did. After the next file only
  the connections with packets in it are decoded again, and of a long one the parts at
  its end.
- A search that is repeated reads only what the first one kept. With 160 decoded
  connections of 50 polls it took 0.5 s, and 0.6 to 0.8 s in a new process. Decoding them
  took 34 s the first time.
- With 4 new connections of 50 polls in every file, a search of everything after each
  import took 0.7 s at 1 file, 1.5 s at 32 and 3.0 s at 96. In the large files, a search
  of the last 20 s of one device after each import took 7 to 12 s for 24,000 polls, at
  file 40 as at file 1. The same search again took 0.3 s at 1 file and 1.0 s at 40.
- The quality view after each import has to read only the new file, as long as the server
  keeps running. A server that starts reads the headers of all files once. For 32 of the
  large files that took 28 s.
- The decoded results took 4.5 GB in those 40 searches, three times the captures. They are
  only a cache. The workspace removes old ones when it needs the room.
- There is no quality view above 1 GiB of captures or 4,096 connections, counted once
  for each file that contains them. A search then says that its view is missing. A timeline then has
  the coverage of its own connections only.
- In 90,002 connections in three captures, one of them to a Modbus device with 60 polls, a search of its registers took
  2 to 5 s, a timeline of it 9 to 12 s, and a map of the devices in two minutes 6 to 8 s. A map of all is
  refused after 1 s, because it has at most 65,536. Before, no timeline of that device was possible and no map
  of any time.
- One evidence export takes at most 512 files.
- No run used a real recorder, a network disk or a second program that reads at the same
  time. The captures were in the page cache of the host, so reading from a slow disk was
  not measured.

### Several replays at a time

A search [decodes with helper programs](search/TRANSACTIONS.md#several-at-a-time). These runs
decoded synthetic Modbus polls for the first time, on the same host with release binaries
(`python3 -B -m scripts.bench_decoders --bin target/release --scratch PATH`). The numbers
are polls a second, from the middle one of three runs:

| Helpers | 20 connections of 500 polls | 4 connections of 3,000 polls, in parts | 20 connections of 300 polls of 10 registers | Memory of the helpers |
|---:|---:|---:|---:|---:|
| 1, no other program | 1,142 | 1,247 | 641 | |
| 2 | 2,152 | 2,300 | 1,205 | 0.2 GB |
| 4, the default | 3,814 | 4,135 | 2,049 | 0.4 GB |
| 8 | 5,647 | 6,075 | 2,571 | 0.7 GB |

- All answers of one column were the same bytes.
- Before one native program [made the rows](search/TRANSACTIONS.md#rows-and-their-evidence), the first line
  was 385, 382 and 260, and four helpers took 0.8 GB.
- Each helper runs that program, which takes memory of its own: about 500 MB for 2,500 polls in one part, the
  longest part there is.
- The search itself takes in the results one after the other, which is why eight are less than
  twice as fast as four.
- The sections about large captures, rotated files and [a recorder](#following-a-recorder) were measured with
  an earlier version, which wrote the evidence of every message in a search and kept it. So decoding took
  about three times as long there, and a workspace took more space.

### Dividing a long connection that goes on

In a rotation, a connection of more than about 600 polls is decoded [in parts](search/TRANSACTIONS.md#long-connections),
and a program has to find them after each new file of a recording. These runs did that on the same host
with release binaries (`python3 -B -m scripts.bench_plans --bin target/release --scratch PATH`). Every file
had 20,000 packets of synthetic Modbus polls. The time is for all connections together and includes
starting the program:

| Files | 4 connections, from the first packet | Only the new file | 48 connections, from the first packet | Only the new file |
|---:|---:|---:|---:|---:|
| 1 | 0.05 s | 0.07 s | 0.05 s | 0.08 s |
| 8 | 0.36 s | 0.06 s | 0.37 s | 0.10 s |
| 20 | 0.90 s | 0.06 s | 0.95 s | 0.12 s |
| 40 | 1.81 s | 0.07 s | 1.83 s | 0.14 s |
| 80, 1.6 million packets | 3.82 s | 0.08 s | | |

- Both ways gave the same parts.
- What is kept for it took 0.3 MB for the 4 connections and 2.8 MB for the 48.
- It grows by about 110 bytes for each part, and is written again after each file. So the time still
  grows, but only a little.
- **The first message of a long connection that somebody opens waits for all packets of it to be read**, once
  for as long as the workspace is open. That is the time from the first packet.

### Searching decoded traffic again

These runs searched rows that were decoded before, on the same host with release binaries
(`python3 -B -m scripts.bench_outlines --bin target/release --scratch PATH`). There were 800,001
values from 20 connections of 4,000 polls, in 240 parts, with one write, one rejected request and
one request without a response. The time is the middle one of three runs:

| Search | Found | Reading all rows | With [outlines](search/TRANSACTIONS.md#storage-and-rebuilding) |
|---|---:|---:|---:|
| Every value | 800,001 | 5.67 s | 5.68 s |
| Every value of one register | 80,001 | 3.49 s | 3.35 s |
| One register above a value | 1 | 2.73 s | 0.14 s |
| An address that nobody reads | 0 | 2.64 s | 0.12 s |
| A write | 1 | 2.65 s | 0.13 s |
| A request without a response | 1 | 2.44 s | 0.12 s |
| A rejected request | 1 | 2.47 s | 0.12 s |

- Both ways gave the same answers and counts.
- **A search that every part can answer is as slow as before**, because all rows are read.
- Outlines help if the rare rows are in few parts. If every part has one, every part is read.
- The first search after an update from an earlier version still reads all rows, and makes the
  outlines.

### Following a recorder

These runs used the [follower](product/RECORDER.md) with release binaries on the same host.
`dumpcap` wrote the files, but it read synthetic Modbus polls from a pipe and not from a
network interface. Meanwhile somebody asked for the newest sessions every five seconds.

| Ten minutes, a new file every ten seconds | 1,000 polls a second, 200 connections | 50 polls a second, 50 connections, decoded in advance |
|---|---:|---:|
| Packets in 60 files | 1,801,197 | 90,297 |
| Missing after the import | 0 | 0 |
| Time from first seeing a file until it can be searched, middle and longest | 0.54 s, 0.74 s | 0.25 s, 0.36 s |
| List of sessions, middle and longest | 0.03 s, 0.11 s | 0.05 s, 0.47 s |
| Workspace, compared with the captures | 2.0 times | 27.3 times |
| Memory of the follower | 39 MB | 263 MB |

- A new file is seen after at most two seconds, which comes on top of the time above.
- **Decoding in advance is slower than a busy network.** The run above used one program for it.
  Up to 11 files waited, and it took another 158 s after the last one. With
  [four helpers](#several-replays-at-a-time) up to 3 files waited, and it took 48 s. Files that wait
  can be searched by session.
- An open connection is decoded again from its beginning after each file, or from its last part
  once it has more than about 600 polls. So the same traffic takes more time than in one file. The runs
  above are older. Then that began at about 2,000 polls, and whenever a person asked for something, the
  helpers lost what they had begun.
- The rows for register searches take most of the space of the second run. They are kept up to
  1 GiB for all recorders together.
- 3,000 files of 34 KB with 200 polls each: a person with a full folder waits 386 s for all of
  them. After that one more file takes 2.4 s, the list of sessions of all files 1.2 s
  and the status 0.2 s. Each file takes 21 to 25 entries of the 262,144 that a workspace may have.
- `verify-workspace` found nothing wrong after each run.
- No real network was followed. The longest run took 30 minutes. It is one of the runs with
  [seven kinds of traffic](product/READINESS.md#measured-with-synthetic-traffic), some of which
  missed the proposed targets.

## Not done

[What is still open](product/OUTSTANDING.md) is the full list, by topic. These are the main
points about the workspace:

- The timeline, baselines and questions are for Modbus only.
- An evidence export holds about 4,000 register values with their links. More need several
  exports of shorter periods.
- After a lost packet no later reply in that connection is
  [verified](search/TRANSACTIONS.md#how-sure-a-reply-is), however long it stays open. A connection that
  was open before the capture began has no verified reply at all.
- A response that comes long after its request, in another
  [part](search/TRANSACTIONS.md#long-connections) of the connection, has a row of its own. If that part does
  not show the request any more, the row has no register address, and a written value stays
  unconfirmed in the timeline.
- Live recordings, shared workspaces and one exported part or session still take
  16 MiB each in the Investigator.
- A Modbus client that sends every request with one transaction identifier gets no verified
  reply any more after the device left one request without a response, until the connection ends. The
  later replies are [candidates](search/TRANSACTIONS.md#how-sure-a-reply-is) for the request before
  them. For a device that is one reply behind, and for a client that always has several requests under
  way, these are the wrong requests. Nothing uses the time between a request and its reply to
  tell these apart.
- A DNP3 request without a response leaves all later exchanges with its sequence number, every 16th
  one, only a candidate until the connection ends, also if the station answered all others.
  An IEC 104 connection has no pairs after a lost packet or after bytes that cannot be read.
- A captured BGP session in `pcap-depth analyze` holds at most 128 routes:
  the session gets the depth limits, whose `active` bound (128) counts routes.
  A synthetic session of 32 four-prefix UPDATEs passes and 33 fails with
  `bgp_rib_elements`. With that bound and the element and work bounds lifted,
  the 16 MiB retention limit binds at about 2,000 routes when every UPDATE
  shares its attributes and about 1,000 when each has its own, at about 15 KB
  of resident memory per route. Raising the bound needs a memory budget shared
  by all of a capture's BGP sessions, which can number 128; the per-route
  state is still the larger cost. A captured session also ends at each 256 KiB
  reconstruction window, and the next window has no OPEN.
- `bgp import-mrt` refuses the 15-minute RIS updates file
  (`bgp_import_native_continuity`, at 443 MB of memory). `bgp
  import-mrt-stream` with `chronology` or `window` is the path that scales.
- `pcap-evidence analyze` builds its whole report in memory and refuses one
  over 512 MiB, which this traffic mix reaches at about 9 MiB of capture.
  Larger captures need `pcap-stream` or `pcap-product`.
- The gate has only been run on Linux x86-64. Windows and macOS are untested
  since the workspace change.
- Live input uses a single dumpcap source for a finite run. Production
  interface loss, continuous rotation, worker distribution and operation
  on macOS and Windows have not been qualified.
- The [desktop workflow](product/INVESTIGATOR.md) passed a headed Chrome
  159 browser-to-server test on KDE Plasma with Wayland. Human usability, assistive technologies
  and other browsers still need evaluation.
- The session index leaves portless IP protocols unassigned. The default TCP
  policy can differ from reconstruction across late SYNs and idle cuts.
  [Tracker mode](index/CONTRACT.md) retains generations and refuses a late
  SYN that would displace assigned frames. Operator workloads remain open.
- BGP output describes what a source recorded. It does not establish router
  state, route installation or reachability. See [LIMITATIONS](LIMITATIONS.md).

## Needs the owner

These parts of the original specifications need data, machines or a decision that
this repository does not have. The code they concern is in place and was tested on
synthetic or public data only. The [readiness page](product/READINESS.md#what-the-owner-has-to-supply)
lists the questions, and has a check to run next to a recorder.

| Subject | What is missing |
|---|---|
| [Going live](#local-sealed-file-indexing-and-session-replay) | Feed rate, rotation size, the accepted delay until traffic is searchable, and one run through the real writer. |
| [Arkime](product/ARKIME.md) in use | Which dashboard queries must give the same answer, the accepted cost, and a run on the real feed. |
| [Zeek](product/ZEEK.md) in use | Which logs, packages and detections are used today. |
| [Baselines](product/BASELINES.md) | Approved representative data, to see how many alerts a person would have to review. |
| [Deployment](product/DEPLOYMENT.md) | Windows, macOS and a cloud endpoint to test on. |

## Local session replay measurements

Run `python3 -B -m scripts.bench_replay --bin target/debug --scratch PATH --runs 3`
with an empty scratch directory and default debug binaries. The report
records source hashes, session and build identities, limits and raw trials.
These small synthetic runs used Linux 7.0.0-48-generic, Python 3.14.4,
an AMD Ryzen AI Max+ PRO 495 with 32 logical CPUs and 67 GB of RAM.

Each cell gives cold / warm results. For each session, three cold runs
started without the result and three warm runs reused it. The OS page
cache stayed enabled. Each run used a fresh interpreter without cached
bytecode, so it includes about 14 ms to compile modules on first use. A
second warm request in one process took about 4 ms. Latency covers the
workspace request. Read counts measure logical bytes from Linux rchar,
including waited children, pipes and executable hashing. Physical disk
traffic was not measured. RSS gives the larger of the interpreter and
largest child high-water marks. Disk counts retained scratch bytes after
the call, including inputs and workspace, excluding temporary peaks.

| Fixture | Frames | Median ms | Median bytes read | Cache hits | Peak RSS KiB | Max retained bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| modbus | 10 | 67.525 / 18.332 | 52657084 / 264708 | 0 / 3 | 30864 / 30352 | 154055 / 154055 |
| dnp3 | 9 | 77.225 / 19.325 | 53032252 / 399155 | 0 / 3 | 32104 / 30196 | 288341 / 288341 |
| boundary | 7 | 70.458 / 21.311 | 52702055 / 292462 | 0 / 3 | 30620 / 29772 | 172071 / 172071 |
| long | 15 | 90.447 / 18.678 | 53353710 / 557990 | 0 / 3 | 33448 / 30356 | 435385 / 435385 |
| bench-modbus-1 | 9 | 59.791 / 16.711 | 52543363 / 240416 | 0 / 3 | 30136 / 30056 | 107631 / 107631 |
| bench-modbus-4 | 18 | 78.406 / 16.66 | 53149122 / 482822 | 0 / 3 | 32676 / 30292 | 351539 / 351539 |
| bench-modbus-16 | 54 | 149.518 / 17.069 | 55575629 / 1453727 | 0 / 3 | 43812 / 29900 | 1328468 / 1328468 |
