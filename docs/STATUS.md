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

## In progress

The architecture refactor in
[`implementation/ARCHITECTURE_PLAN.md`](implementation/ARCHITECTURE_PLAN.md).
Done: one Cargo workspace under `crates/`, one integration-test binary per
crate, one gate script, one fuzz crate, a dependency-free kernel crate
(`crates/core`), shared test support (`crates/testkit`), and a parity test that
pins every difference between the snapshot and streaming engines
(`crates/stream/tests/it/parity/`). The remaining phases remove the duplicated
transport and protocol implementations and split BGP into its own crate. Until
they land, expect the same behaviour to be implemented in more than one crate.

## Backlog

Found while refactoring and not yet fixed. Each is pinned by a parity
allowlist row so it cannot change silently.

- The streaming HTTP/1 detector selects SIP traffic as HTTP and then reports a
  framing error (`crates/product/tests/fixtures/sip.pcap`).
- Snapshot reports a DNP3 request as unanswered across a transport gap or
  rejected overlap, while it treats the same discontinuity as ambiguous for
  Modbus (`fixtures/semantics/dnp3_split_gap.pcap`, `dnp3_split_conflict.pcap`).
- The engines disagree on Modbus roles for flows off the configured port:
  snapshot leaves the role unknown, streaming infers it from the PDU shape.
- Streaming merges "timestamp absent" and "timestamp not exact in nanoseconds"
  into one diagnostic name.
- Snapshot does not decapsulate GRE; streaming does.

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
