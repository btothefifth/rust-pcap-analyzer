# rust-pcap-analyzer

**Evidence-native network forensics.** This project turns historical network
packets into reproducible, explainable findings. Original bytes, decoded facts,
request/response pairing and device interpretations stay distinct, and each
claim traces back to the recorded bytes that support it.

Existing tools answer neighboring questions:

- Arkime asks what traffic occurred and where its packets are.
- Zeek asks what meaningful events occurred.
- Wireshark asks what is inside the packets.

This project asks what happened at the application or process level, how we
know, and what original evidence supports it.

These capabilities overlap. This is not a claim to replace any of those tools,
and none of the advantages described here has been demonstrated at scale.

The direction, the competitive analysis and the roadmap are in the
[product strategy and local-first roadmap](docs/product/product-strategy-and-local-first-roadmap.pdf)
(PDF).

## What works today

Everything in this section is on `main` and checked by the local gate.
[docs/STATUS.md](docs/STATUS.md) is the one status page.

- **`pcap-evidence`** is the core library and command-line analyzer.
  - It reads classic PCAP and PCAPNG, inspects packets, and reconstructs
    bounded TCP streams with explicit gaps and conflicts.
  - It reports DNP3, Modbus/TCP and IEC 60870-5-104 semantics with
    request/response correlation. Every value points back to source byte
    spans.
  - Its protocol list is in the [protocol matrix](docs/PROTOCOL_MATRIX.md).
- **`pcap-stream`** runs the same decoding in bounded memory and emits an
  NDJSON event log with coverage statements. Its coverage and history limits
  are in the [streaming contract](docs/streaming/CONTRACT.md).
- **`pcap-history`** keeps an on-disk TCP journal with generations, range
  queries and protocol continuation over a stored range.
- **`pcap-product` and `pcap-depth`** (in `crates/product`) add more industrial
  and IT protocol decoders, NDJSON and TLV output, and source-bound BGP
  capture, MRT and BMP stores. See the
  [BGP completion contract](docs/product/BGP_COMPLETION.md).
- **The local investigation workbench** (`tools/desktop/`, `desktop/web/`) is a
  loopback web interface over analysis results. It has an evidence inspector
  that shows contributing frames, byte spans, hashes and packet bytes. See
  [GUI](docs/product/GUI.md).
- **`pcap-evidence-ffi`** is a C ABI over snapshot analysis.

A quick inspection of a checked-in synthetic capture:

```sh
cargo run --locked --offline --bin pcap-evidence -- inspect crates/snapshot/tests/fixtures/mixed_sections.pcapng
```

Bounded product analysis of a capture, into a new workspace directory:

```sh
cargo run --locked --offline --bin pcap-depth -- analyze capture.pcap --workspace depth-run --format ndjson
cargo run --locked --offline --bin pcap-depth -- bgp state depth-run/bgp.journal --output bgp-state.json
```

The second command reads the sealed journal the first one produced. Product
outputs are never overwritten, so choose new output paths. MRT and BMP imports
have their own source-store commands, documented in their contracts.

## Principles

- **Four layers, four kinds of claim.** Each of these layers carries its own
  status:
  - observed bytes;
  - decoded fields;
  - request/response pairing;
  - register-map interpretation.

  An identical retransmission adds a witness. Missing or conflicting bytes
  never become a typed value. A resolved citation is not proof that a claim is
  true. A typed claim about the wire is not proof of the physical world.
- **Explicit uncertainty.** Gaps, conflicts, truncation, ambiguous identities
  and unknown timestamps are reported. They are never filled in. A missing
  decoded event does not mean the event did not happen. See the
  [evidence policy](docs/adr/0001-evidence-policy.md).
- **Index cheaply, reconstruct on demand.** A header-only session index
  covers all traffic. Deep reconstruction runs only on selected sessions,
  replayed from their original packet records.
- **Versioned, retroactive analysis.** Source versions, analyzer build, profile,
  decoder and map versions are pinned. Rerunning with the same inputs
  reproduces a finding. Rerunning with changed inputs gives a separately
  identified result and a diff. The earlier finding stays.
- **AI is an optional consumer.** The deterministic engine establishes the
  facts. A model may explain them and cite evidence references, but it is never
  part of the evidence trust root.
- **Local first.** Three deployment profiles:
  - **A, native offline (mandatory):** Rust binaries and a filesystem store.
    No containers, cloud account or network.
  - **B, local services (optional):** real local search and S3-compatible
    services.
  - **C, cloud endpoints (later):** repeats B's contract suite against real
    endpoints.

  Cloud adapters will implement the local contracts. They do not define them.
- **Separate evidence tiers.** These are reported separately:
  - local native tests;
  - real local-service tests;
  - endpoint qualification;
  - scale measurements;
  - third-party parity.

  A mock is never cloud parity, and a failed or skipped hosted CI run is not a
  passing gate.

## Architecture we are converging on

```text
immutable capture objects (versioned)
  ├─ session index + sealed range index   header-only; identity, ledger, offsets, record hashes
  │   └─ search projection                rebuildable; committed artifacts stay the authority
  ├─ verified export                      a session's original records + provenance manifest
  │   └─ existing reconstruction engines  normalize scope → TCP → Modbus / DNP3 / ...
  └─ evidence workbench                   field → original bytes, across segments and files
```

Search is three tiers. The session index covers all traffic cheaply. A semantic
index covers selected protocols and transactions. Evidence replay does deep
reconstruction and verifies original bytes. Search reports which traffic was
semantically analyzed, and unprocessed candidates are never counted as
non-matches. The crates and pipeline that exist today are described in
[ARCHITECTURE](ARCHITECTURE.md).

## Roadmap

Each feature request is a draft pull request whose branch holds a design note
with objectives and acceptance criteria. None of them is on `main` yet, and
[STATUS](docs/STATUS.md) says what has landed. The
[strategy PDF](docs/product/product-strategy-and-local-first-roadmap.pdf) has
the acceptance criteria shared by every feature.

| Stage | Feature requests | Local outcome |
|---|---|---|
| Foundation | #6 sealed-capture session and range index; #7 sessions across rotated captures; #8 session export and replay; #9 object-store reads and committed search projection; #13 field-to-bytes evidence view; #14 versioned Modbus register maps | Header-only indexing, exact export, field evidence |
| M0 | #17 first integrated milestone | Rotated fixtures: find a session, export it, replay it, trace a field to its original bytes |
| M1 (wave A) | #18 local investigator workspace; #19 portable incident evidence packages; #20 versioned replay jobs, cache and analysis diffs | A one-command local demo, offline case verification, pinned replay and diff |
| M2 (wave B) | #21 hybrid semantic transaction search; #22 capture quality and visibility view; #23 asset identity and communication topology; #24 industrial process and configuration timelines | Semantic query, coverage context, topology and process timelines from local evidence |
| M3 (wave C) | #25 evidence-backed natural-language investigation; #26 interoperability and evidence pivots; #27 multi-sensor observation correlation; #28 evidence-backed behavioral baselines | An optional model, interoperability, correlation and baselines, evaluated on fixtures |
| M4 (wave D) | #29 portable deployment, scale and migration rehearsal | Native and local-service acceptance, migration rehearsal, reproducible local benchmarks |

Measurement and parity work proceeds when its inputs exist:

- #10, index and replay throughput;
- #11, comparison with Arkime;
- #15, matching the Zeek output contract.

Continuous capture (#12) and live workers (#16) are deferred.

**The product is historical investigation, not live traffic monitoring.**

- **The narrow slice comes first.** #18 to #24 are the product spine, with #19
  available early. AI, multi-sensor analytics and behavioral detection are
  optional follow-ons.
- **The first pilot** uses a seeded local corpus. An investigator identifies a
  requested setpoint and whether it was acknowledged or read back, and finds
  the supporting bytes. They then export a case package that another person
  verifies offline. The pilot is measured against the existing
  Arkime/Zeek/Wireshark workflow, and no speed advantage is claimed before it
  is measured.

## Supported scope and limits

The analyzer works offline. The core parser handles:

- the supported capture containers;
- link and network layers;
- transport reconstruction;
- the protocol subsets in the [protocol matrix](docs/PROTOCOL_MATRIX.md).

Unsupported or incomplete data stays explicit where the format permits.

BGP outputs describe source-bound observations and candidate route state. They
do not prove:

- source authenticity;
- bilateral endpoint negotiation;
- actual router state or route installation;
- reachability or causality.

The streaming path reports bounded-window coverage. It does not reconstruct
complete history across discarded windows. Passive captures show the values
that were communicated. They do not show true physical state or changes that
were never observed. Read [limitations](docs/LIMITATIONS.md) before using the
tools on real captures.

Captures may contain credentials, personal data or other sensitive payloads.
Payload output is opt-in for the core CLI. Handle source files and generated
reports under the appropriate authority. The checked-in fixtures are synthetic,
and the public corpus manifest does not fetch captures by default.

## Build and reference

Rust 1.85.1 is pinned in `rust-toolchain.toml`. Every crate is a member of one
Cargo workspace with no external dependencies, so the tools build and run
offline. Python runs the local gate and fixture tooling, not the Rust
applications.

`python3 scripts/check.py full` is the acceptance signal. Hosted CI mirrors it
when its quota allows.

- [Modbus/TCP parser profile](docs/product/MODBUS_TCP.md)
- [Library API](docs/API.md) and [file formats](docs/FORMAT.md)
- [Architecture](ARCHITECTURE.md): crates, pipeline and rules
- [Status](docs/STATUS.md) and
  [contributing and local checks](CONTRIBUTING.md)
- The archived
  [architecture plan](docs/archive/2026/implementation/ARCHITECTURE_PLAN.md)
- [Architecture decisions](docs/adr/README.md), including the
  [evidence policy](docs/adr/0001-evidence-policy.md)
- [Source references](docs/SOURCES.md)
- [Product strategy and local-first roadmap](docs/product/product-strategy-and-local-first-roadmap.pdf)
- [MIT license](LICENSE)
