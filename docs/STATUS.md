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
  DNP3 and Modbus/TCP semantics with request/response correlation, and a JSON
  report whose values point back to source byte spans.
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

## Not done

- No sustained fuzz campaign has been run. A bounded one has, with libFuzzer,
  ASan, debug assertions and overflow checks, seeded from
  `scripts/build_hardening_corpus.py`. It ran all 18 targets for 300 s each, then
  the four BGP targets for another 300 s each after the BGP integer-rule
  change; the four BGP targets ran 0.9 to 10 million
  inputs each. Both runs left no crash, timeout or leak artifacts. Corpora
  were not kept. `fuzz-build` in the gate only type-checks the targets.
- No benchmark on a large real capture, and no memory or throughput figures.
- Fixtures are synthetic. One bounded comparison against another analyzer on
  a real corpus has been run: per-field route actions and prefixes against
  mrtparse 2.2.0 over six 128-row windows of a 2 MB RIPE RIS updates slice.
  Under the default session context no route is comparable, because the file
  starts mid-session and every UPDATE is quarantined. Under
  `--session-context mrt-subtype`, on the first 5,249 records, 1,523 fields
  agree and 5 disagree, all five a treat-as-withdraw for NEXT_HOP 0.0.0.0
  (RFC 7606) where mrtparse reports the wire announcement. The other fields
  are outside the adapter's coverage. The export of the whole slice fails
  explicitly at a 234-route MP_REACH UPDATE: each route replicates the
  attribute evidence, including the MP_REACH value that lists every prefix,
  so the field charge of such an UPDATE grows with the square of its route
  count. No broader parity, scale or throughput claim follows.
- The gate has only been run on Linux x86-64. Windows and macOS are untested
  since the workspace change.
- Live capture is limited to the Linux helper in `crates/product/live/`, and
  only its denial path is tested.
- The desktop web interface has unit tests for its model and view code but no
  browser-to-server test.
- BGP output describes what a source recorded. It does not establish router
  state, route installation or reachability. See [LIMITATIONS](LIMITATIONS.md).
