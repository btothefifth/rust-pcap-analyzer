# rust-pcap-analyzer

Investigate historical PCAP and PCAPNG captures and trace findings back to
their original bytes. For example, find a requested setpoint, check whether
a response acknowledged it and look for a later read of the same register.
A write request alone cannot tell you what happened at the device.

## Try a local investigation

```sh
cargo build --locked --offline --workspace --bins
python3 -m scripts.demo
```

The [offline demo](docs/product/DEPLOYMENT.md) uses small, checked-in
captures. It opens a rotation with a missing member, repeats the analysis
with the member restored and verifies the exported case in a second
workspace. See [setup](docs/product/DEPLOYMENT.md#prepare-a-machine) for
the toolchain and dependency cache.

## Product direction

An investigator starts with the session index, searches decoded transactions
where replay coverage permits and opens a field to inspect its source records.
A gap or an unanalyzed candidate stays visible. Saved cases include the
dependencies another investigator needs to check a finding offline.

The [product strategy and local-first roadmap](docs/product/product-strategy-and-local-first-roadmap.pdf)
explains this direction. [Status](docs/STATUS.md) tracks implementation and
measurements. The next pilot compares a setpoint investigation and a
second-person case check with the team's existing Arkime, Zeek and Wireshark
workflow. Feed capacity and deployed parity still need operator measurements.
For an authorized interface, [record and analyze a finite live capture](docs/product/LIVE_CAPTURE.md).
[Follow its events](docs/product/LIVE_CAPTURE.md#watch-events-in-another-terminal)
from another terminal with `python3 -B -m tools.product.live watch DIRECTORY`.
Wait for `watch.verified` before treating the recording as complete.
Long-running feeds still use a rotating recorder and sealed-file ingestion.

### Principles

- **Four kinds of claim stay apart**: observed bytes, decoded fields,
  request and response pairing, and what a register map says a value means.
  Each has its own status. See the [evidence policy](docs/adr/0001-evidence-policy.md).
- **Uncertainty is part of the answer.** Gaps, conflicts and truncation are
  reported and never filled in. A missing event does not mean nothing happened.
- **Index everything cheaply, reconstruct on demand.** A header-only index
  covers all traffic. Decoding runs on selected sessions, from their original
  records, and unprocessed candidates never count as non-matches.
- **Findings are repeatable.** Sources, executables, settings and maps are
  pinned. Changed inputs give a separate result and a diff.
- **A model may explain a finding but never establish one.**
- **Local first.** Everything works offline from native binaries and files.
  Services are optional and implement the same local contracts.

## Included tools

- **`pcap-evidence`** is the core library and command-line analyzer. It reads
  classic PCAP and PCAPNG, inspects packets, reconstructs bounded TCP streams,
  and reports protocol observations. Its protocol list is in the
  [protocol matrix](docs/PROTOCOL_MATRIX.md).
- **`pcap-evidence-stream`** provides bounded-window streaming analysis and
  event output. Its coverage and history limits are described in the
  [streaming contract](docs/streaming/CONTRACT.md).
- **`pcap-index`** indexes a capture or declared rotation. **`pcap-session`**
  [exports and replays selected sessions](docs/export/CONTRACT.md), preserving
  each field’s original packet locations.
- **`pcap-bundle`** [traces transaction fields](docs/bundle/CONTRACT.md) to
  their original bytes and checks typed claims against selected evidence.
- **`pcap-search`** [searches committed sessions](docs/search/CONTRACT.md)
  across files and exports the matching records from a pinned revision.
- **`pcap-product`** uses the same [protocol registry](docs/product/PROTOCOLS.md)
  for files and live sources. Live mode requires local dumpcap. It publishes
  a PCAPNG recording, NDJSON events and a receipt for replay.
- **`pcap-depth`**, in `crates/product`, adds bounded offline
  protocol analysis and source-bound BGP capture, MRT, and BMP stores. It can
  replay, query, export, and analyze persisted route evidence. See the
  [BGP completion contract](docs/product/BGP_COMPLETION.md), which links the
  wire, state, source and analysis contracts.

The snapshot CLI offers a quick inspection of a checked-in synthetic capture:

```sh
cargo run --locked --offline --bin pcap-evidence -- inspect crates/snapshot/tests/fixtures/mixed_sections.pcapng
```

For bounded product analysis of a capture, use a new workspace directory:

```sh
cargo run --locked --offline --bin pcap-depth -- analyze capture.pcap --workspace depth-run --format ndjson
cargo run --locked --offline --bin pcap-depth -- bgp state depth-run/bgp.journal --output bgp-state.json
```

The second command reads the sealed journal produced by the first. Product
outputs use no-overwrite publication; choose new output paths. MRT and BMP
imports have separate source-store commands documented in their contracts.

## Supported scope and limits

It is [not ready to replace the tools of a production network](docs/product/READINESS.md). That page
says for which use it can be tried, and [what is still open](docs/product/OUTSTANDING.md) lists the
known faults and limits.

The analyzer is an offline evidence tool. The core parser handles supported
capture containers, link and network layers, transport reconstruction, and the
protocol subsets listed in the [protocol matrix](docs/PROTOCOL_MATRIX.md).
Unsupported or incomplete data remains explicit where the format permits; gaps,
conflicts, ambiguous identities, and uncertain timestamps are not filled in by
guesswork.

BGP outputs describe source-bound observations and candidate route state. They
do not prove source authenticity, bilateral endpoint negotiation, actual router
state, route installation, reachability, or causality. The
streaming path reports bounded-window coverage and does not reconstruct complete
history across discarded windows. See [limitations](docs/LIMITATIONS.md) before
using the tools on real captures.

Captures may contain credentials, personal data, or other sensitive payloads.
Payload output is opt-in for the core CLI; handle source files and generated
reports under the appropriate authority. The checked-in fixtures are synthetic.
The public corpus manifest does not fetch captures by default.

## Build and reference

The repository pins Rust 1.85.1 in `rust-toolchain.toml`. Every crate is a
member of one Cargo workspace with no external dependencies, so the tools
build and run offline. Python is used for the local gate
(`python3 scripts/check.py`) and fixture tooling, not by the Rust applications.

- [Follow process values and readbacks](docs/product/PROCESS_TIMELINE.md)
- [Trace observed communications](docs/product/TOPOLOGY.md)
- [Check capture quality and coverage](docs/product/QUALITY.md)
- [Open the desktop packet inspector](desktop/README.md)
- [Search decoded register items and inspect coverage](docs/search/TRANSACTIONS.md)
- [Search the points of DNP3 and IEC 104 stations](docs/search/POINTS.md)
- [Run and compare pinned replay jobs](docs/product/replay-jobs.md)
- [Export a portable case and check it offline](docs/cases/PACKAGES.md)
- [Compare saved Arkime queries](docs/product/ARKIME.md) and [Zeek logs](docs/product/ZEEK.md)
- [Import and resolve observations](docs/product/INTEROP.md)
- [Correlate capture points](docs/product/SENSORS.md) and [check baselines](docs/product/BASELINES.md)
- [Ask a bounded offline question](docs/product/QUESTIONS.md)
- [Open a local investigation workspace](docs/product/INVESTIGATOR.md)
- [Follow the files of a recorder](docs/product/RECORDER.md)
- [Inspect protocol statistics, filter fields and locate bytes](docs/product/DISPLAY_FILTERS.md)
- [Trace a session across two rotations](docs/product/ROTATED_SESSION.md)
- [Modbus/TCP parser and operator register maps](docs/product/MODBUS_TCP.md)
- [Library API](docs/API.md) and [file formats](docs/FORMAT.md)
- [Architecture](ARCHITECTURE.md): crates, pipeline and rules
- [Status](docs/STATUS.md), [contributing and local checks](CONTRIBUTING.md) and the
  archived [architecture plan](docs/archive/2026/implementation/ARCHITECTURE_PLAN.md)
- [Architecture decisions](docs/adr/README.md), including the [evidence policy](docs/adr/0001-evidence-policy.md), and [source references](docs/SOURCES.md)
- [MIT license](LICENSE)
