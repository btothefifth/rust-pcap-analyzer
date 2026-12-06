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
- `AdjRibIn` keeps one copy of each distinct path-attribute value and route
  scope, and each route refers to it. A RIB embedded in an import or a
  captured session follows its caller's retention limit (16 MiB by default)
  instead of a fixed 8 MiB output limit. Hashing and comparing a route's
  attributes count against the work limit, and routes that share one value
  share its lookup. This does not move the captured-session limit; see Not
  done.
- `bgp chronology` and `bgp window` write `bgp.route-evidence.v3` and
  `bgp.evidence-row.v5` by default, which record an UPDATE's attributes once
  instead of once per route (`--evidence-format legacy-v2` writes the earlier
  layout), and take `--max-rows`. The candidate-state and replay-feed
  documents still carry only `route-evidence.v2` and refuse a v3 observation.
  An MRT stream replay finds a session by an index, counts that index in its
  retained bytes, and no longer charges work in proportion to the retained
  session bytes for each row. A continuity update refused by a limit leaves the
  replay state as it was. On the RIPE RIS files below, every export that used to stop
  now completes: the updates file under the default context (335 MB of output
  in 3.8 s, where it stopped on `mrt_stream_work`), the same file under
  `--session-context mrt-subtype` (2.0 GB in 19 s, where it stopped at a
  234-route UPDATE) and the RIB prefix with `--max-rows 100000000` (3.7 GB in
  46 s, where it stopped on `bgp_evidence_rows`), each in under 10 MiB of
  memory.
- The stream engine encodes events directly into a reused buffer instead of
  building a JSON tree, SHA-256 has an unrolled round function and a one-block
  path, outputs are buffered, and a single-fragment DNP3 message reuses its
  decode. Outputs are byte-identical (the goldens did not change).
- The S7 framer reads the RFC 1006 COTP connection and disconnect TPDUs and
  non-S7 data TPDUs, so an S7 or MMS connection is recognised from its
  handshake, including CR and CC TPDUs that carry user data (kept opaque).
  The MMS depth decoder unwraps ISO 8327 session Connect and Accept user data,
  so an MMS Initiate decodes, and the CIP depth decoder decodes the request
  inside an Unconnected Send addressed to the Connection Manager; service 0x52
  on any other object (a Logix Read Tag Fragmented) stays undecoded. The
  tshark comparison found the first three.
- IEC 60870-5-104 is a core protocol like DNP3 and Modbus/TCP: the snapshot
  and stream engines decode its APCI and ASDUs (59 type identifiers), pair
  U-format and command activation messages, take `--iec104-port` (2404 by
  default) and are compared by the parity test. A command pairs only when its
  ASDU decodes completely, a first boundary counts as verified only at stream
  offset 0, and the stream engine applies `--application-bytes` per APDU. The
  ASDU decoder reads the single-command state from bit 0 only. The synthetic
  `fixtures/semantics/iec104_session.pcap` and `iec104_incomplete.pcap` cover
  it.

## Measured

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
gaps listed above.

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
`bench.py check` (gate step `bench`) runs every capture command on one 4 MiB
capture and fails if a command exits abnormally, uses more than about twice
its memory on that capture, or writes less than it read. One capture size
cannot show memory growing with the input; the table above does.

These figures decide against an on-disk BGP query index for now: the limits
below bind long before query cost does.

## Not done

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
- Live capture is limited to the Linux helper in `crates/product/live/`, and
  only its denial path is tested.
- The desktop web interface has unit tests for its model and view code but no
  browser-to-server test.
- BGP output describes what a source recorded. It does not establish router
  state, route installation or reachability. See [LIMITATIONS](LIMITATIONS.md).
