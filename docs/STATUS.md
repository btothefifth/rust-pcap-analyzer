# Status

This is the only status page. It says what works today, what is being changed,
and what is not done. Dated reviews and receipts from earlier work are in
[`archive/2026/`](archive/2026/); they describe past states of the code.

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
- **C ABI** (`pcap-evidence-ffi`) over snapshot analysis, with a linked C test.

## Open work

The architecture refactor is complete as planned: one Cargo workspace under
`crates/` with a dependency-free kernel (`core`), one protocol crate
(`protocols`), BGP in its own crate, shared test support (`testkit`), v2 output
schemas validated by the `schemas` gate, and a parity test that pins every
remaining difference between the snapshot and streaming engines
(`crates/stream/tests/it/parity/`). Its plan, with a progress table that lists
each deviation, is archived at
[`archive/2026/implementation/ARCHITECTURE_PLAN.md`](archive/2026/implementation/ARCHITECTURE_PLAN.md).
The deviations its P6 row recorded for BGP types and writers are since done:
one `PathId`, `Prefix` and `ApplyStatus`, and every BGP output document is built
under `crates/bgp/src/render/`.

Left open:

- Every output id has a schema file. A golden case produces each id except
  `bgp.association.v5` (the flow report, which `bgp associate` writes only when
  the other store yields no internal evidence) and the library-only ids; for
  those, samples the tests pin are checked instead. Two ids no Rust output
  produces, `container-inspection.v1` and `interpretation.v1`, are checked by
  the vectors in `tools/tests/` rather than by a golden case. The 54 BGP,
  association-input and DNP3 file reconciliation files were derived from
  outputs (see [schemas/README](schemas/README.md)), so the variants of one id
  share one object with optional members. Open protocol data is checked only
  for the integer rule.

## Backlog

Nothing found while refactoring is left unfixed.

Fixed since the refactor:

- A route-evidence document a caller hands the library
  (`Observation::from_normalized`, `RouteEvidence::from_normalized`,
  `FeedRecord::from_normalized`) is held to the typed shape of its schema
  files, nested documents included: a member or value outside them is refused,
  and the reader retains the document rebuilt from the checked values. So
  route evidence reaches candidate-state, association and replay output only
  as schema values. Other caller data those outputs carry (the evidence of a
  caller reset, internal association inputs and source-event witnesses) is
  outside this check.
  The check found one writer value the route-evidence and BMP event files did
  not describe (a malformed attribute envelope without a type code); the files
  now allow it.
- `CandidateState` is in `crates/bgp/src/rib/candidate_state/`, no longer
  under a `legacy` module: it is the reducer of MRT and BMP replay, feed replay
  and association selection, and its rules differ from `AdjRibIn` on purpose
  (a conflict instead of an input-order winner, control messages as metadata,
  NOTIFICATION closes a generation). The read-only `AdjRibIn` projection of a
  candidate state, which no command used, is removed.
- The depth sink ends only the sessions of the reconstruction window that
  closed. It used to reset every family's state at any window's boundary, so a
  flow whose window closed wiped the others' state: BGP messages lost their
  endpoints in three public captures (found by the tshark comparison below).
  A window that opens more sessions than the element budget now fails with
  `depth_window_sessions` instead of resetting.
- An MRT stream replay (`bgp chronology`, `bgp window`) tracks up to 4,096
  peer sessions instead of 128; a RIPE RIS updates file failed at its 129th.
  Its per-session continuity contexts have the same bound: a synthetic file of
  1,100 peers used to stop with `bgp_mrt_continuity_contexts`.
  Exports admit up to 16 GiB of output (was 256 MiB), since they are written as
  they are produced.
- The library refuses the summary outputs of an MRT store replayed under
  `mrt-subtype` (`query` and `policy` without full evidence, and
  `expectations`), as the CLI already did: those rows do not repeat the
  `session_state_not_observed` issue, so they would drop the label.
- The streaming HTTP/1 detector requires an `HTTP/1.0` or `HTTP/1.1` version on
  the request or status line, so SIP (`crates/product/tests/fixtures/sip.pcap`)
  is no longer selected as HTTP.
- The snapshot engine decodes tunnels by default (`Config::tunnels`, depth 4;
  `--tunnel-depth 0` turns it off), so GRE is no longer an unsupported
  transport in its default walk. The stream engine already decoded up to four
  tunnels by default (`max_tunnel_depth`).
- Modbus messages have private fields; DNP3 Group 70 file objects have one
  parser (`protocols::dnp3::file_object`) for the semantic, depth and
  file-transfer readers.
- A stream DNP3 analyzer that fails mid-window blocks its flow's transactions
  (`competing_observation`) and makes its confirmations ambiguous, as in the
  snapshot engine.
- A DNP3 transport fragment dropped before its final segment competes with a
  transaction of its key that it could complete, in both engines.
- Binding an application to its reconstructed flow is correlation work: the
  snapshot correlator charges one unit per carried and cited span against
  `max_correlation_checks` before it builds the packet sets
  (`snapshot::correlate::bound_flow`).
- A stream DNP3 issue cites the packets the decoder named for it (and their
  bytes when they are one contiguous range), as the snapshot report does, not
  every packet of its chunk.
- **BGP route state & MRT export scaling.** `AdjRibIn` interns shared path
  attributes and route scopes (`Arc`), removing the fixed 8 MiB
  `output_bytes` clamp in `for_embedded_projection` and cutting per-route
  logical accounting from ~26 KB to ~5.7 KB (1,000 routes across 250
  four-prefix UPDATEs fit under 5.7 MiB). `bgp4mp_replay` indexes sessions in
  $O(\log S)$ and tracks retained bytes incrementally, and `mrt_stream_visit`
  no longer charges quadratic `session_bytes * 8` work per row. `bgp chronology`
  and `bgp window` accept `--max-rows N` (up to 100,000,000) and default to the
  shared-attribute `route-evidence.v3` / `evidence-row.v5` layout (with
  `--evidence-format legacy-v2` preserved), eliminating $O(N^2)$ attribute
  repetition on multi-prefix UPDATEs (a 300-route IPv6 `MP_REACH` UPDATE
  exports in 0.08 s).
- **Decoder & streaming serialization throughput.** Direct bounded `JsonBuf`
  serialization for stream events (`Event::encode_into`), 8-round unrolled
  safe-Rust SHA-256 with single-block/single-byte fast paths, 256 KiB output
  buffering, cached single-span witness formatting, and DNP3 single-fragment
  semantic reuse cut wall time across every capture analyzer while keeping
  every byte of output identical (1.45×–1.67× faster on the 8 MiB mixed
  capture before IEC 104 core semantics were added).
- **RFC 1006 / ISO Session / CIP fixes from tshark cross-checking.**
  `iso::frame::s7` now frames COTP class-0 connection/disconnect controls
  (`CR`/`CC`/`DR`/`DC`) and non-S7 `DT`/`ED` TPDUs so real RFC 1006 S7 and MMS
  TCP streams are detected from their opening handshake;
  `iso::depth::session_presentation` unwraps ISO 8327 Session Connect/Accept
  (`0x0d`/`0x0e`) PGI `0xc1` User Data so ACSE/MMS Initiate PDUs decode;
  `cip::depth::message` decodes `0x52` (`Unconnected Send`) embedded CIP
  requests and route paths.
- **IEC 60870-5-104 promoted to core protocol.** Added `ProtocolId::Iec104`,
  `Iec104Probe`, typed stream/snapshot decoder (`iec104::decode`), shared
  58-type ASDU semantic-subset decoder (fixing `single_command` SCS bit-0
  masking and reserved bit-1 reporting, and adding structured VTI, bitstring,
  protection, and parameter fields), `Iec104Pairing` (U-frame and command
  activation/deactivation correlation), `--iec104-port` (default 2404),
  snapshot/stream parity facets (`Iec104Messages`, `Iec104Pair`), schema
  definitions, and synthetic `fixtures/semantics/iec104_session.pcap`.

## Measured

**Fuzzing.** All 18 libFuzzer targets ran for one hour each with
AddressSanitizer, debug assertions and overflow checks: 1.02 billion inputs,
no crash, timeout or leak. The minimized corpus (10,882 inputs) is checked in
as `fuzz/corpus.tar.gz`, and the `fuzz-replay` gate step runs every input. Edge
counts per target are in [fuzz/README](../fuzz/README.md); source-level
coverage was not measured.

**Comparison with tshark** (`tools/compare_tshark.py`), expanded to compare
frames, addressing, Modbus/TCP, DNP3, BGP, IEC 104 (APCI format + snapshot and
depth ASDUs/IOAs), S7 (`rosctr`, `pdu_reference`, `function`), EtherNet/IP +
CIP (`command`, `session_handle`, `status`, and nested CIP services), OPC UA
(`message_type`, `chunk_type`, `channel_id`), MMS (`invoke_id`), and GOOSE
(`app_id`, `st_num`, `sq_num`, `gocb_ref`, `conf_rev`). Checked on public
captures kept outside this repository: Wireshark wiki `SampleCaptures`
(`iec104.pcap`, `IEC104_SQ.pcapng`, `s7comm_varservice_libnodavedemo.pcap`,
`s7comm_reading_plc_status.pcap`, `mms.pcap`), `wireshark/wireshark`
`test/captures/opcua-abort-message.pcapng` (with `--tshark-decode-as
tcp.port==48020,opcua`), `automayt/ICS-pcap` (`talabor1_1.pcap` for ENIP/CIP),
and `ITI/ICS-Security-Tools` (`GOOSE.pcap`), plus the checked-in synthetic
`fixtures/semantics/iec104_session.pcap` — zero differences across all compared
fields (119 IEC 104 APCI / 95 ASDUs / 239 IOAs, 160 S7 PDUs, 46 confirmed MMS
invoke IDs / 163 total MMS PDUs, 146 ENIP envelopes / 416 CIP services, 16 OPC
UA chunks, 8 GOOSE frames). Earlier checks on 12 BGP/BGPsec/BMP/DNP3/Modbus/IEC
104 captures agreed identically (aside from tshark not dissecting Modbus
connections opened from port 502).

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

**Throughput and memory** (`scripts/bench.py`), on one core of a Linux x86-64
machine, with the 8 MiB synthetic capture of interleaved Modbus/TCP, DNP3,
IEC 104 and BGP sessions plus DNS; output was counted and discarded (note that
`pcap-evidence` and `pcap-stream` now also emit full IEC 104 semantic subsets,
increasing output volume by ~20% over the pre-IEC-104 baseline):

| Command | Input | MiB/s (post-IEC-104) | Peak RSS | Output per input byte |
|---|---|---|---|---|
| `pcap-evidence analyze` | 8 MiB | 4.28 (5.37 pre-IEC-104) | 575 MiB | 55 |
| `pcap-stream analyze` | 8 MiB | 1.42 (2.02 pre-IEC-104) | 38 MiB | 79 |
| `pcap-product analyze` | 8 MiB | 1.29 (1.62 pre-IEC-104) | 37 MiB | 81 |
| `pcap-depth analyze` | 8 MiB | 0.79 (0.99 pre-IEC-104) | 40 MiB | 100 |
| `pcap-depth bgp import-mrt-stream` | 27 / 89 MB RIS | 81 / 113 | under 4 MiB | |
| `pcap-depth bgp chronology` | 89 MB RIS RIB | 1.6 | under 6 MiB | |

The streaming commands keep memory flat as the input grows. The time is CPU
in the semantic decoders, which give every field its own evidence: on
single-protocol captures DNP3 runs at 0.6 MiB/s and Modbus at 1.1 MiB/s, while
traffic the stream engine only reassembles runs at 5 to 6 MiB/s. A 256 MiB
`pcap-product` run stopped at the benchmark's 16 GiB output limit, at 41 MiB
peak RSS, so it has no throughput figure.
`bench.py check` (gate step `bench`) runs every capture command on one 4 MiB
capture and fails if a command exits abnormally, uses more than about twice
its memory on that capture, or writes less than it read. One capture size
cannot show memory growing with the input; the table above does.

These figures decide against an on-disk BGP query index for now: the limits
below bind long before query cost does.

## Not done

- Captured BGP sessions still end at each 256 KiB reconstruction window (and
  the next window has no OPEN), and `bgp import-mrt` / `import-bmp` retain
  full RIB history in memory; for multi-million-route Internet tables, `bgp
  import-mrt-stream` with `chronology` or `window` (default `shared-v3`,
  configurable `--max-rows`) is the streaming path that scales.
- `pcap-evidence analyze` builds its whole report in memory and refuses one
  over 512 MiB, which this traffic mix reaches at about 9 MiB of capture (now
  including IEC 104 semantics). Larger captures need `pcap-stream` or
  `pcap-product`.
- The gate has only been run on Linux x86-64. Windows and macOS are untested
  since the workspace change.
- Live capture is limited to the Linux helper in `crates/product/live/`, and
  only its denial path is tested.
- The desktop web interface has unit tests for its model and view code but no
  browser-to-server test.
- BGP output describes what a source recorded. It does not establish router
  state, route installation or reachability. See [LIMITATIONS](LIMITATIONS.md).
