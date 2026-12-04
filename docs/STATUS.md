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
Two deviations are recorded in its P6 row. BGP keeps its separate path-id,
prefix and apply-status types. Only the route-evidence writers live in
`render/`; the other output documents stay with their owners.

Left open:

- Both BGP evidence rows (`bgp.evidence-row.v1` from `--comparison-fields
  legacy-v1`, `.v2` from `per-field-v2`) render MRT `seconds` and
  `microseconds` (u32) as decimal strings, against the integer rule. Following
  the rule would need a new id for each mode; the rows are kept byte-stable
  instead (`tools/research/bgp_compare.py` reads either form). Every other BGP
  and history output follows the rule.
- BGP keeps its own span and packet shapes.
- `PolicyResult.{endpoint_rib_established, propagated_route_established}` are
  claims kept as data, outside the `render::claims` tables (a test sets one true
  to reach the terminal oracle). The schema pins both to `false`.
- Every id a command-line tool writes has a schema file, and a golden case
  produces it, except `bgp.pipeline-boundary.v2` and
  `bgp.captured-source-event.v4` (a decoded continuity gap), which pinned CLI
  test samples and `tools/tests` vectors cover. The 54 BGP, association-input and DNP3 file reconciliation
  files were derived from outputs (see [schemas/README](schemas/README.md)),
  so the variants of one id share one object with optional members. Open
  protocol data is checked only for the integer rule. Ids that only the
  library API returns have no file: `bgp.replay-feed.v1`,
  `bgp.replay-receipt.v1` and `bgp.replay-association.v1` (`analysis::replay`),
  `bgp.candidate-boundary.v1` (a caller-asserted `Observation::reset`) and
  `register-model.v1` (a Modbus register map supplied in code).

## Backlog

Found while refactoring and not yet fixed:

- `snapshot::correlate::bound_flow` collects a stream's carried and cited
  packet sets before the correlator charges any work for them. This is linear
  in data the caller already holds, but it is not counted against
  `max_correlation_checks`.
- A stream DNP3 issue cited as a transaction witness covers the whole chunk.
  When a chunk carries unrelated frames before an unfinished response, the
  witness cites those frames too. The snapshot engine reports the decoder's
  issue packets (`crates/stream/src/plugin/dnp_workflow.rs`).

Fixed since the refactor:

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

## Not done

- No sustained fuzz campaign has been run. A bounded one has, with libFuzzer,
  ASan, debug assertions and overflow checks, seeded from
  `scripts/build_hardening_corpus.py`. It ran all 18 targets for 300 s each, then
  the four BGP targets for another 300 s each after the BGP integer-rule
  change; the four BGP targets ran 0.9 to 10 million
  inputs each. Both runs left no crash, timeout or leak artifacts. Corpora
  were not kept. `fuzz-build` in the gate only type-checks the targets.
- No benchmark on a large real capture, and no memory or throughput figures.
- No comparison against another analyzer on a real corpus. Fixtures are
  synthetic.
- The gate has only been run on Linux x86-64. Windows and macOS are untested
  since the workspace change.
- Live capture is limited to the Linux helper in `crates/product/live/`, and
  only its denial path is tested.
- The desktop web interface has unit tests for its model and view code but no
  browser-to-server test.
- BGP output describes what a source recorded. It does not establish router
  state, route installation or reachability. See [LIMITATIONS](LIMITATIONS.md).
