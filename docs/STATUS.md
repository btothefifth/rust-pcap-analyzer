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
Left open there:

- Protocols: Modbus messages still have public fields; DNP3 Group 70 file
  objects are read by three decoders with different accepted layouts; in the
  stream engine a non-budget analyzer error mid-window is a protocol issue, and
  the messages it prevented from decoding are unknown to the correlator.
- Correlation: an unfinished DNP3 transport reassembly (a first segment with no
  final one) is not a competing observation.
- BGP: the module split is mostly done; some files keep several concerns (see
  the P6 row). BGP and history store outputs keep their v1 encodings: 64-bit
  values are numbers, and BGP keeps its own span and packet shapes.
- Schemas: the BGP import, replay and query outputs, the history store outputs
  and `depth-run.v1` have no schema file; open protocol data is checked only
  for the integer rule.

## Backlog

Found while refactoring and not yet fixed. Each is pinned by a test so it
cannot change silently.

- The streaming HTTP/1 detector selects SIP traffic as HTTP and then reports a
  framing error (`crates/product/tests/fixtures/sip.pcap`). Documented in
  `docs/streaming/CONTRACT.md` (Plugins); the detector itself is unchanged.
  Pinned by the `http1` rows of the parity allowlist
  (`crates/stream/tests/it/parity/allowlist.rs`).
- Snapshot decodes tunnels only with `--tunnel-depth` (`Config::tunnels`);
  its default walk still reports GRE as an unsupported transport. The parity
  test runs the snapshot with tunnels on, so this is pinned instead by
  `tunnel_decoding_is_configured_and_reports_tunnelled_tcp_flows` in
  `crates/snapshot/tests/it/wire.rs`.

## Not done

- No sustained fuzz campaign has been run; `fuzz-build` only type-checks the
  targets.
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
