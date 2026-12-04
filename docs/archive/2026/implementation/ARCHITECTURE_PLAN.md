# Architecture audit and refactor plan

Audited tree: `98f0fc4f` (head of PR #5, `plan/modbus-tcp-parser-completion`;
local commit `594cac2`, published commit `db4a70b`). Audit date: 2026-12-03.

This file is written for an agent to execute. Section 1 says how to work.
Section 2 lists the architectural problems with evidence. Section 3 fixes the
target architecture as numbered decisions (`AD-n`). Section 4 is the ordered
work. Section 5 lists what needs the owner. Section 6 says what the audit did
not check.

## 1. How to execute this plan

### 1.1 Ground rules

1. **Validate locally.** The acceptance signal for every work package is the
   local check command (`scripts/check.py` after package P1.6; the commands in
   P0.3 before that). Hosted CI is a mirror. Never wait on it, never cite it as
   proof, never gate a merge on it.
2. **Disk.** `AGENTS.md` sets a 200 GB project ceiling. Measure before any
   build (`du -sB1 . ~/.cargo ~/.rustup`). Stop at 150 GB and reclaim before
   continuing. Build with `CARGO_INCREMENTAL=0` and
   `CARGO_PROFILE_DEV_DEBUG=line-tables-only` until P1.3 makes those the
   workspace defaults. Use one target directory (`$PWD/target`).
3. **Pure moves are separate commits.** A commit that moves or renames files
   changes nothing else except the paths that must follow. Check with
   `git diff -M --stat HEAD~1`: moved files show as renames.
4. **Behaviour changes are named.** A package marked *behaviour change* is the
   only place output bytes may change. It regenerates the affected golden files
   in the same commit and the commit message lists each changed output. All
   other packages leave every golden file byte-identical.
5. **Package size.** One package is one branch and one PR against the refactor
   integration branch. Keep the non-move diff under about 1,500 lines. Split a
   package that grows past that.
6. **Review stop rule.** One fresh review per package. Fix in-scope findings.
   Put out-of-scope findings in the backlog section of `docs/STATUS.md`
   (created in P1.8) instead of into the PR. After three review rounds with
   in-scope correctness findings still open, stop and report to the owner. Do
   not loop. PR #5 ran 41 rounds with one clean pass; section 2 item A10
   explains why, and this plan removes those causes first.
7. **Do not weaken evidence semantics.** Policy decisions 1–10 in
   `docs/adr/0001-evidence-policy.md` (formerly `docs/ENGINEERING.md`) (immutable source bytes, exact time, no synthesized
   bytes, explicit gaps and conflicts, no overwrite, explicit budget failure)
   stay true after every package. They are recorded as AD-14.
8. **Deletions.** Delete code only when this plan names it, or when it has no
   caller, no test and no documented contract. Anything else goes to the owner
   list in section 5.

### 1.2 Order and dependencies

```mermaid
graph LR
  P0[P0 baseline + goldens] --> P1[P1 workspace + one entrypoint]
  P1 --> P2[P2 testkit + parity harness]
  P2 --> P3[P3 kernel extraction]
  P3 --> P4[P4 one transport pipeline]
  P3 --> P6[P6 BGP crate]
  P4 --> P5[P5 one protocol model]
  P5 --> P7[P7 types, errors, limits]
  P6 --> P7
  P7 --> P8[P8 output schemas v2]
  P1 --> P9[P9 Python, JS, desktop]
  P8 --> P10[P10 documentation]
  P9 --> P10
```

P6 (BGP) and P9 (tooling) do not touch the transport or protocol crates and can
run alongside P4–P5 once P3 has landed. Everything else is sequential.

## 2. Findings

Sizes: 82K lines of Rust source, 51K lines of Rust tests, 14.8K lines of Python,
72 Markdown documents (12K lines). Evidence below was gathered by reading and
grep; nothing was compiled or run during the audit (section 6).

### A1. Build topology multiplies artifacts and has no single entrypoint

- 11 `Cargo.toml` files, each its own workspace: root, `streaming`, `history`,
  `history-app`, `product`, `product/ffi`, four fuzz crates,
  `tools/pcap-parser-oracle`. Six lockfiles for the runtime crates, none with a
  registry dependency.
- `target/` is 35 GB: 26 GB in `debug/deps`, 7.9 GB in `debug/incremental`.
  `product/tests` has 38 integration-test files; each links the 56K-line
  library with full debuginfo and is rebuilt for default plus six feature
  profiles (`scripts/validation_frontier.py:45-59`). Only 6 of those 38 files
  contain `cfg(feature)`.
- Four validation drivers (`scripts/validate.py`, `validate_product.py`,
  `validate_followup.py`, `tools/evidence/qualify.py`); the cargo command list
  is restated in six places including two workflows and `CONTRIBUTING.md`.
- No `rustfmt.toml`, `clippy.toml`, `[workspace.lints]` or `[profile.dev]`.

### A2. Shared code lives in leaf crates; dependency direction is inverted

- `history` depends on `streaming` for three functions
  (`history/src/pipeline.rs:19`: `network::{decode, normalize, peel}`) whose
  code depends only on the root crate.
- `history-app` (335 lines) depends on `product` (56K lines, BGP included) for
  one 728-line parser (`product/src/deep/continuation.rs`).
- `product` and all BGP code depend on `streaming` for one projection,
  `events::Evidence::bytes` (12 call sites).
- Link, tunnel, MPLS, 802.11 and SCTP decoding exists only in
  `streaming/src/network.rs`; the root engine rejects those captures
  (`src/wire.rs:315-342`).
- The root crate is both the transport kernel every crate uses and a
  two-protocol snapshot product. Module cycles inside it: `engine`↔`correlate`,
  `engine`↔`detection`, `dnp3`↔`semantics::dnp3_workflow`,
  `modbus`↔`semantics::modbus`, `semantics`↔`report`.

### A3. Three packet-to-transport drivers and a duplicated loss-attribution protocol

- Drivers: `engine::analyze` (`src/engine.rs:246-578`, one 333-line function),
  `State::packet/layers/transport` (`streaming/src/runner.rs:562-1366`),
  `Pipeline::layers` (`history/src/pipeline.rs:225-425`).
- The fragment-to-TCP provisional-header protocol added in PR #5 is implemented
  in `src/engine/fragments.rs:76-167` and again across
  `streaming/src/runner.rs` and `streaming/src/network.rs:626-863`. Of 31 PR #5
  commits touching the transport files, 23 touched both sides.
- `FragmentReassembler::push_with_invalidation` (`src/fragment.rs:216`) is 234
  lines and takes two `FnMut` callbacks. Its behaviour mode is chosen by
  `observer.is_none()` (`src/fragment.rs:273,310`).
- The same fact has different diagnostic codes per driver
  (`invalid_tcp_checksum_observed` in `src/engine.rs:407`,
  `invalid_transport_checksum_observed` in `streaming/src/runner.rs:1175`).
- `history/src/state.rs:224-401` is a second TCP generation-ownership model
  beside `src/tcp.rs:877-897,1139-1245`. TCP overlap cutting exists three times
  (`src/tcp.rs:159`, `history/src/query.rs:243-328`, Python `StreamStore`).
- The Ethernet/VLAN walk exists four times (`src/wire.rs:324`,
  `streaming/src/network.rs:77`, `product/src/layer.rs:24`, plus history via
  streaming); the IPv6 extension-header loop three times.

### A4. Three protocol extension mechanisms and three decoder stacks

- Root: `ProtocolProbe`/`ProbeRegistry` feeding a hard-coded
  `if dnp … else if modbus` chain and a closed `ApplicationData` enum
  (`src/engine.rs:101-111,492-547`). A third protocol touches at least nine
  files.
- Streaming: `ProtocolDetector`/`Registry` (`streaming/src/plugin.rs`). Not
  generic in practice: eight `protocol == "modbus"` branches and
  protocol-specific fields on `Output` (`plugin.rs:107-111`).
- Product: `FramingPlugin` over a 30-name `Protocol` enum. Link-layer protocols
  have no hook, so `ProductSink` intercepts packet events and re-reads each
  packet from a second file handle (`product/src/output.rs:114-138`).
- Inside `product`, each family is decoded up to three times: framing in
  `protocols/{industrial,it,semantic_fields}.rs`, depth in `deep/*.rs`, and
  re-framing in `deep/continuation.rs:61-134`. Examples: BACnet header walk
  ×3, BACnet tag parser ×2, ENIP/CPF ×3, BER ×2 with different rules.
- Across crates: Modbus MBAP framing ×3 (`src/modbus.rs:361`,
  `streaming/src/plugin.rs:1501`, `product/src/deep/continuation.rs:64`); DNP3
  object layout table ×2; DNP3 Group 70 parser ×3; DNP3 function table ×4 with
  one divergence (function 31: `src/dnp3.rs:449-455` vs
  `src/semantics/dnp3_workflow.rs:605-613`).
- Correlation is implemented twice and has drifted: root blocks DNP3
  confirmation candidates when an unverifiable fragment shares the scope
  (`src/correlate/dnp3_confirmations.rs:140-158`); streaming does not
  (`streaming/src/plugin.rs:609-748`).
- Six unlinked protocol-name tables (`product/src/protocols/mod.rs:162`,
  `deep/mod.rs:51-64`, `deep/sink.rs:868-881`, `deep/continuation.rs:41-44`,
  `registry.rs:39`, `layer.rs:42-48`).

### A5. An output-only JSON tree is the internal data model

`src/json.rs` is an encoder with no parser. Its `Json` tree is nevertheless the
value passed between layers:

- Streaming `Event.data` is `Json`; `product/src/deep/sink.rs` looks fields up
  by key and re-materialises bytes from disk (`sink.rs:701-733,148-176`).
- `bgp::decode_pcap` returns `Json` (`product/src/deep/bgp.rs:482`).
  `Observation::from_normalized(&Json)` re-walks it at 16 call sites, and
  `bgp_state.rs:1570-3225` (1,655 lines) re-validates it, re-running wire
  parsing on hex carried inside the JSON.
- `history/src/typed_range_impl.rs` re-parses the JSON that `range()` produced
  in the same process; it is pulled in with `include!` and escapes rustfmt.
- A Modbus summary is rendered to a `modbus-pdu-v2:` token and parsed back
  in-process (`src/correlate.rs:338` → `src/report.rs:283-287`).
- 37 struct fields in the BGP code are typed `Json`; 69 functions take `&Json`.

### A6. Strings are the vocabulary; `Error` is a data channel

- 40 `&'static str` struct fields in the root crate; control flow matches on
  them (`src/correlate.rs:286-388`, `src/report.rs:242,281,573-574`).
- `Error.field` is forwarded into report output (`src/dnp3.rs:594`,
  `src/correlate.rs:123`). Renaming an error field changes output.
- `Error::limit(...)` has 79 distinct free-form labels in root, 98 in the BGP
  state half, about 600 call sites in the BGP storage half.
- `format!("{:?}")` output is part of schemas (`src/report.rs:326,330,767`,
  `product/src/deep/bgp_pipeline.rs:105`) and part of a persisted identity
  seed (`streaming/src/network.rs:436` feeding `history/src/state.rs:187-194`).

### A7. Public mutable fields force decode-then-reverify

319 `pub` fields and no `#[non_exhaustive]` in `src/`. Because callers can
mutate results, consumers re-derive them:
`verified_fragment_witness` (`src/semantics/dnp3_workflow.rs:579-752`) re-parses
every DNP3 link frame; Modbus uses `Arc::ptr_eq` binding
(`src/modbus.rs:162-183`) and re-validates at render time
(`src/report.rs:234-273`). About 33 test lines mutate public fields to prove
these defences.

### A8. Limits and budgets have no owner

- One flat 17-field `Limits` reused for unrelated purposes (`max_records` caps
  TCP headers at `src/tcp.rs:864`; `max_correlation_checks` seeds a TCP loss
  budget at `:749`). `limits.validate()` runs per fragment and per TCP push.
- A second `semantics::Limits`; `StreamConfig` silently replaces five `Limits`
  fields (`streaming/src/config.rs:100-119`); four BGP limit structs; about
  nine meter/budget types across the tree; four hand-written JSON tree walkers
  for size accounting.
- Defaults disagree: history defaults to 1 TiB source and disk
  (`history/src/model.rs:38-40`); `pcap-depth analyze` writes journals up to
  8 GiB that the legacy replay path reads with 16 MiB limits
  (`product/src/bin/pcap-depth.rs:101,830`).

### A9. Seven sealed-store implementations, at least eight publish paths

- Magics: `PCBGP001`, `PCBMRT01`, `PCBBMP01`, `PCBMRT02`, `PCHIST01`,
  `PCIDX001`, `PCEVTLV1`. Each has its own reader, writer, cursor and
  truncation handling. `bgp_bmp_store.rs` duplicates about 220 lines of
  `bgp_mrt_store.rs` and has drifted (label cap, control-character check, error
  kind). `bgp_store.rs:1379-1599` is a near-clone of `history/src/codec.rs`.
- The `.partial` + `hard_link` publish is written in `src/publish.rs`,
  `streaming/src/main.rs`, `product/src/main.rs`, `history-app/src/main.rs`,
  `bgp_stream_commands.rs` and several times in `pcap-depth.rs`. Most do not
  fsync the directory. `pcap-depth` creates the workspace directory before
  parsing, so a rejected import blocks a retry (`pcap-depth.rs:413,516`).
- Opening an MRT or BMP store hashes, parses and reduces the whole file every
  time. `VerifiedStore::load` loops entries × versions × observations
  (`bgp_persisted.rs:595-762`).
- History writes checkpoints every 10k packets that no Rust code reads;
  recovery is always a full rebuild (`history/src/pipeline.rs:583-591,680-717`).

### A10. A leaf crate's persisted bytes dictate control flow in the core

- History journal NOTICE bodies are `format!("…:{e}")` of root and streaming
  `Error` text (`history/src/pipeline.rs:286,292,302,317`). The sealed fixtures
  contain strings such as `network_decode:truncated at byte 111 (ipv4_payload)`.
- Consequences already in the tree: two GRE errors merged into one message
  "because the v1 history journal includes this diagnostic in its seal"
  (`streaming/src/network.rs:418-423`); "v1 ordering" branches in
  `src/fragment.rs:271-282,617`.
- Byte-affecting inputs are not persisted: default limits and inline constants
  (`history/src/pipeline.rs:245-258,308`); the engine identity is a
  hand-maintained string (`history/src/model.rs:9`).
- Streaming events embed error text in a hash chain
  (`streaming/src/runner.rs:551,660`).
- There is no stated compatibility policy, so every change is treated as a
  byte-identity exercise. This is the main reason PR #5 (titled for Modbus)
  grew to +11.4K lines over 95 files with `src/tcp.rs` +1,127 and
  `src/fragment.rs` +864.

### A11. BGP is 54% of the Rust source and sits in one flat module

- 42.5K of 51.7K lines in `product/src/deep/` are BGP; 33.7K of 37.9K lines in
  `product/tests/`. `deep::decode` has no BGP arm; BGP shares only `Limits`
  and four byte helpers with the rest of `deep`.
- Zero trait definitions across about 217 structs and 67 enums. One 8-module
  import cycle: `bgp`, `bgp_import`, `bgp_state`, `bgp_session`, `bgp_rib`,
  `bgp_mrt`, `bgp_bmp`, `bgp_mrt_stream_store`.
- Structure by privacy hack: `bgp/mrt.rs` and `bgp/bmp.rs` are children of the
  decoder to reach its private items; six flat files are `#[path]` children of
  store modules; `bgp_mrt.rs` vs `bgp/mrt.rs` and `bgp_bmp.rs` vs `bgp/bmp.rs`
  own different things under the same name.
- Two live route-state reducers plus a bridge (`CandidateState` in
  `bgp_state.rs:707`, `AdjRibIn` in `bgp_rib.rs:199`,
  `from_candidate_state` at `bgp_rib.rs:1389`); session and capability state in
  five places; three path-id types; four prefix JSON writers.
- "Persisted" is a magic sniff feeding a struct with parallel `captured_*` and
  `imported_*` fields; the three-arm dispatch is written twice
  (`bgp_persisted/replay.rs:43-211`, `pcap-depth.rs:825-989`).
- `bgp_replay.rs` (1,047 + 726 lines) has no production caller.
- `pcap-depth.rs` is about 65% BGP; `bgp()` is a 420-line function.

### A12. God functions

36 BGP functions and about 20 others exceed 100 lines. Largest:
`bgp/mrt.rs::replay_message_record` 562, `bgp_store.rs::replay` 483,
`dnp3::decode` 476, `capture::Decoder::decode` 435, `bgp/bmp.rs::replay_record`
427, `bgp_persisted.rs::load` 422, `pcap-depth.rs::bgp` 421,
`semantics::dnp3::objects` 416, `bgp.rs::decode_attribute_value` 376,
`DeepSink::augment` 371, `report::snapshot_fields` 348,
`continuation::Parser::unit` 348, `correlate::transactions_with_flows` 344,
`engine::analyze` 333, `runner::State::layers` 312. Highest parameter count:
`retain_source_event` with 15 (`bgp_mrt_store.rs:1431`).

### A13. Test architecture

- 63 integration-test binaries, 1,182 `#[test]` functions. No shared test
  support crate. The BGP message framer is written at 47 sites in 26 files;
  `fn open` ×13; temp-dir structs ×19; classic-pcap header writers ×6.
  `tests/support/tiny_capture.rs` is `#[path]`-included from five places in
  four workspaces.
- 715 of 5,695 assertions are substring matches on encoded JSON. Because
  `Json` has no parser, 10 product test files shell out to Python
  (`product/tests/bgp_persisted_cli.rs:964-1034`), so `cargo test` needs a
  Python interpreter.
- No harness compares the snapshot and streaming engines over the fixtures.
  The only cross-check is a substring count of `read_mapping`
  (`streaming/tests/semantic_pipeline.rs:1794-1814`).
- 151 tests in 8 files are organised by review round
  (`*_feedback.rs`, `feedback_regressions.rs`, `hardening.rs`,
  `bgp_phase1.rs`).
- `tests/TEST-MANIFEST.json` lists 317 selectors (root crate only) and is
  compared as an exact list by `scripts/static_check.py`; it was edited in 14
  of PR #5's 40 commits.
- Test hooks in production paths: `src/fragment.rs:634-635`,
  `src/modbus/pdu.rs:109-114`.
- No gate compiles any of the 14 fuzz targets. `history/fuzz` no longer
  compiles (its `Key` literal lacks `link_interface`). BGP, MRT and BMP have
  no fuzz target.

### A14. Generated proof is committed and nothing reads it

`evidence/` holds 13 JSON receipts (1.57 MB) in 11 schemas. Each embeds a
source identity that is stale after the next commit, and no code compares a
receipt to the tree. `validate.py:53` writes its receipt to a tracked path, so
running the root gate dirties the tree. `.gitignore` hard-codes 13 historical
output directory names. Source identity is implemented four times.
`scripts/static_check.py` re-checks in Python what `cargo check` and
`unsafe_code = "forbid"` already enforce, and globs `src/*.rs` non-recursively
so it sees 25 of 35 files.

### A15. Python, JavaScript and desktop tooling

- No `pyproject.toml`, formatter or linter. 647 lines over 120 characters,
  1,056 semicolon-joined statements. Three import roots; runtime modules import
  `scripts.owned_process`, so `python3 tools/evidence_tool.py qualify --help`
  fails with `ModuleNotFoundError` (reproduced).
- Four Python test roots with different invocations.
- `desktop/web/app.js` is hand-edited dense source: 67 lines, lines up to
  1,833 characters; `style.css` is one 8 KB line.
- The desktop server reads `product/research/catalog.json` and the web
  directory from the checkout; research tooling is wired into validation and
  the UI.
- `tools/product/history.py` is a second, unrelated history system with one
  importer, a test.

### A16. Documentation

- At least 12 documents carry a "current state" section and six are called
  "controlling". They contradict each other and the code on test counts,
  versions, priorities, platforms and which features exist.
- No document describes the whole system. `docs/product/ARCHITECTURE.md` is 93
  lines about the September product layer and says "The root and `streaming/`
  crates remain unchanged".
- Thirteen status paragraphs are copied into 50 places; 54 commit hashes in 23
  documents.
- Four of eight JSON schemas are referenced by no code or test.
  `docs/schema/product-framing-v1.schema.json` pinned `/1` while the code emitted `/2`
  (P8: replaced by `docs/schemas/product-framing.v2.schema.json`).
- `AGENTS.md:36-38` sends agents to the 2026-10-02 review for ordered work that
  has already shipped.

### A17. Command-line interfaces

Six binaries, each with hand-written argument parsing. Exit codes differ
(`pcap-depth` always 4; `pcap-product` 2/3/4; history 2 with JSON).
`history` and `history-app` use `std::env::args()`, which panics on non-UTF-8
arguments. The generation-id parser and its tests are copied between them.

### A18. Dead and orphaned code

No caller and no test: `product/src/deep/maps.rs:6-137,163-379` (`DeviceMap`,
`apply_register_map`, `process_image`), `deep/cip.rs:319-464` (`IoSession`),
`deep/iec61850.rs:272-401` (`Observer`), `reassembly.rs:273`, `tlv.rs:142`,
`TcpTracker::refine_reassembly_extent` (`src/tcp.rs:1000`),
`wire::snapped_tcp` (`src/wire.rs:156`), `ErrorCode::FragmentConflict`.
Test-only: `deep/iso.rs:131-184`, `deep/dnp.rs:570-674`,
`deep/bacnet.rs:521-540`. Scripts with no caller: `validate_followup.py`,
`tools/evidence/qualify.py`, `check_browser_native.py`, `gui_smoke.py`,
`benchmark_cli.py`, `differential_tshark.py`, `research_cases.py`,
`.github/workflows/hardening.yml`. `product/ffi/harness.c` is referenced only
by documents.

## 3. Target architecture

### Design paradigm

A layered workspace with one pipes-and-filters transport pipeline. A
dependency-free kernel owns bytes, transport and storage primitives. A protocol
crate owns every dissector. Three drivers (snapshot, windowed stream, disk
history) run the same pipeline with different retention policies. Sinks and
command-line tools sit on top. Cargo's dependency graph enforces the layers.

### Dependency direction

```mermaid
graph TD
  core[pcap-evidence-core]
  protocols[pcap-evidence-protocols] --> core
  snapshot["pcap-evidence (snapshot engine, report, CLI)"] --> protocols
  stream[pcap-evidence-stream] --> protocols
  history[pcap-evidence-history] --> protocols
  bgp[pcap-evidence-bgp] --> core
  product["pcap-evidence-product (sinks, pcap-product, pcap-depth)"] --> stream
  product --> bgp
  ffi[pcap-evidence-ffi] --> snapshot
  testkit["pcap-evidence-testkit (dev-dependency only)"]
```

`stream` may dev-depend on `snapshot` for the parity harness. No other edge is
allowed. A helper needed by two crates moves down to the lowest crate both
depend on.

### Invariants and rules

**AD-1 — Crate layering**
- **Binds:** all crates.
- **Prevents:** shared logic in leaf crates (A2), three drivers (A3).
- **Rule:** the diagram above is the complete set of allowed dependencies.
  `cargo tree` output for each crate is checked by `scripts/check.py`.

**AD-2 — One transport pipeline**
- **Binds:** core, snapshot, stream, history.
- **Prevents:** per-driver packet walks, duplicated fragment/TCP glue, divergent
  diagnostics (A3).
- **Rule:** only `core::pipeline` walks link, tunnel, IP, fragment and TCP
  layers. A driver supplies a `PacketObserver` and an `EvictionPolicy`. A
  driver contains no header parsing.

**AD-3 — One implementation per protocol**
- **Binds:** protocols, snapshot, stream, history, product.
- **Prevents:** three decoder stacks and drifting correlators (A4).
- **Rule:** each protocol is one module in `protocols` exposing probe, framer,
  decoder, optional session, optional correlator, and projection. `ProtocolId`
  is the only name table. Drivers and sinks are adapters and contain no
  protocol field offsets.

**AD-4 — Typed in, JSON out**
- **Binds:** all crates.
- **Prevents:** JSON as the internal API (A5).
- **Rule:** `Json` values are created only by projection code and consumed only
  by encoders. No function reads a `Json` tree built in the same process.
  Reading stored or external JSON goes through one parser module at the
  boundary and yields typed values.

**AD-5 — Validated results are opaque**
- **Binds:** core, protocols, bgp.
- **Prevents:** decode-then-reverify (A7).
- **Rule:** types that carry a validated claim have private fields and are
  constructed only by the decoder that validated them. No second pass
  re-derives what a type already guarantees.

**AD-6 — Vocabulary is enums**
- **Binds:** all crates.
- **Prevents:** stringly control flow, `Error` as data, `Debug` text in output
  (A6).
- **Rule:** notice, issue, status, reason, protocol and limit kinds are enums
  with `as_str()`. Code matches on the enum. `Error` carries a typed kind.
  `Debug` and `Display` output never reaches a schema'd or persisted byte.

**AD-7 — Compatibility lives at versioned boundaries**
- **Binds:** all persisted formats and output schemas.
- **Prevents:** core control flow serving a consumer's stored bytes (A10).
- **Rule:** the compatibility surface is exactly: container formats by magic
  and version, output schemas by `name.vN`, and the history engine identity.
  Golden files pin each. Changing bytes means bumping the version or engine
  identity and regenerating the golden files in the same commit. Persisted
  records carry enum codes and structured fields, never message text. Core
  code takes an explicit policy parameter; it never infers a consumer's format
  from which callback is present.

**AD-8 — One storage and publish implementation**
- **Binds:** core, history, bgp, product, snapshot.
- **Prevents:** seven store implementations, eight publish paths (A9).
- **Rule:** binary cursor and encoder, hash-chain helpers, sealed-blob framing,
  and no-clobber publication live in `core::{codec, sealed, publish}`. A store
  declares its magic, domain string and layout as data and reuses them.

**AD-9 — Budgets**
- **Binds:** all crates.
- **Prevents:** A8.
- **Rule:** limits are per-layer structs validated once at construction into a
  validated type. One `Meter` type does accounting. Every limit has one
  default, defined next to its struct. No default exceeds 1 GiB; larger values
  require an explicit flag.

**AD-10 — No external runtime dependencies; unsafe only in `ffi`** `[ADOPTED]`
- **Binds:** all workspace crates.
- **Prevents:** dependency drift from the existing policy.
- **Rule:** workspace crates depend only on `std` and each other.
  `unsafe_code = "forbid"` everywhere except `pcap-evidence-ffi`.

**AD-11 — Tests**
- **Binds:** all crates.
- **Prevents:** A13.
- **Rule:** one integration-test binary per crate, modules named for
  behaviour. Shared builders live only in `testkit`, which uses no production
  encoder. Assertions on output go through typed accessors. `cargo test`
  needs no interpreter. The parity harness is the authority on snapshot/stream
  agreement, and every difference is a named row in its allowlist.

**AD-12 — Validation**
- **Binds:** scripts, CI, contributors.
- **Prevents:** A1, A14.
- **Rule:** `scripts/check.py` is the only entrypoint and holds the only gate
  table. Receipts are written under an ignored `out/` directory keyed by commit
  and are never committed. Workflows call the entrypoint and add nothing.

**AD-13 — Documentation**
- **Binds:** docs.
- **Prevents:** A16.
- **Rule:** code and tests are the authority. One status file. Contract
  documents contain no dates, commit hashes, PR numbers, test counts or
  platform results. Every checked-in schema is validated against real program
  output by a test, or deleted.

**AD-14 — Evidence semantics** `[ADOPTED]`
- **Binds:** all crates.
- **Prevents:** a refactor that changes what the tool claims.
- **Rule:** `docs/adr/0001-evidence-policy.md` (policy decisions 1–10) hold unchanged.

### Consistency conventions

| Concern | Convention |
| --- | --- |
| Crate and directory names | `crates/<short>/` holds package `pcap-evidence-<short>`; the snapshot crate keeps the name `pcap-evidence`. Binary names stay as they are. |
| Module size | `clippy::too_many_lines` at 150 and `clippy::too_many_arguments` at 7, denied in every crate once it has been through its phase. Existing violations carry `#[expect]` and the count only goes down. |
| Errors | `Error { kind: ErrorKind, offset: Option<u64>, context }`; `ErrorKind::Limit(LimitKind)`; no free-form field string in control flow. |
| Persisted and schema'd text | From `as_str()` tables only. |
| Command-line tools | One argument cursor in `core::cli`; `args_os`; exit codes 0 success, 2 usage, 3 input rejected, 4 internal or I/O; errors as one JSON line on stderr. |
| Limits | `XxxLimits` struct per layer, `XxxLimits::validated()` returns the validated type passed by reference. |
| Output | One span encoding, one packet encoding, one timestamp encoding, shared by all schemas (from P8). |
| Tests | `tests/it/main.rs` plus behaviour modules; scratch space under `CARGO_TARGET_TMPDIR`. |
| Python | One package root (`tools`), `scripts/` holds entrypoints only, formatted and linted by one configured tool. |

### Structural seed

```text
Cargo.toml                 # virtual workspace: members = ["crates/*"]
Cargo.lock                 # the only lockfile for runtime crates
rustfmt.toml  clippy.toml  .cargo/config.toml
crates/
  core/        # error, limits, time, sha256, hex, checksum, json writer, codec,
               # sealed, publish, cli, provenance, capture, writer, wire, layers,
               # fragment/, tcp/, reassembly, pipeline
  protocols/   # api (ProtocolId, Reader, traits, Field/Issue/Status), dnp3/,
               # modbus/, bacnet/, cip/, iec104/, iso/, opcua/, fieldbus/,
               # zigbee/, it/, registry
  snapshot/    # engine, correlate driver, report, index, bin pcap-evidence
  stream/      # config, window policy, events, sinks, bin pcap-stream
  history/     # workspace, journal, index, state, query, continuation,
               # bins pcap-history and pcap-evidence-history-app
  bgp/         # model/, wire/, session/, rib/, import/, store/, persisted/,
               # analysis/, render/, budget, cli/
  product/     # depth sink, NDJSON and TLV sinks, bins pcap-product, pcap-depth
  ffi/         # C ABI over snapshot
  testkit/     # capture, packet, bgp, json, scratch, cli, golden
fuzz/          # one excluded crate with every fuzz target
fixtures/      # all checked-in capture and protocol fixtures
golden/        # pinned outputs per fixture (P0.4)
scripts/check.py
tools/  desktop/  docs/
```

### Deferred

- Moving BGP to its own repository. The crate split makes it possible; whether
  to do it is a product decision.
- Retiring `CandidateState`. Sealed stores embed its snapshot hash, so removal
  is a store-format bump. P6 isolates it under `rib/legacy`.
- History checkpoint resume. P4 deletes the inert checkpoint records unless
  the owner wants resume implemented.
- External dev-dependencies (property testing, a JSON crate for tests). The
  plan stays dependency-free; revisit if the hand-written test JSON parser
  becomes a burden.
- Windows and macOS validation. Rust code stays portable; the local gate is
  Linux.
- An on-disk index for persisted BGP queries. P6 fixes the quadratic load in
  memory only, because the store contract forbids loading a derived projection
  as authority.

## 4. Work packages

Each package lists what to do and the exit gate. "Goldens unchanged" means
`scripts/check.py golden` (from P1.6; the P0.4 test before that) passes without
regenerating.

### P0 — Baseline and safety net

**P0.1 Branch.** Create `refactor/architecture` from
`origin/plan/modbus-tcp-parser-completion` (`db4a70b`). Do not use the local
branch tip: it has the same tree but a diverged history (39 ahead, 38 behind).
Leave the PR #5 branch untouched. If the owner merges PR #5 first (section 5,
D1), branch from `main` instead; the tree is the same.

**P0.2 Disk.** Needs owner approval (D2). Copy `.git/pr5/checkpoint.md` and
every `.git/pr5/review*/review.md` into one compressed archive outside the
checkout but inside the ceiling, then remove `.git/pr5/` (1.3 GB), `target/`
(35 GB, rebuildable) and `.local-build/` (101 MB). Without approval, continue
with the 45 GB stop rule and report measured headroom before each build.

**P0.3 Baseline run.** With the environment from rule 2, run the current gates
once and keep the output in the scratch directory, not in the repository:

```sh
python3 scripts/validate.py --receipt "$SCRATCH/root.json"
CARGO_TARGET_DIR="$PWD/target" python3 scripts/validate_product.py --output "$SCRATCH/product"
for m in Cargo.toml streaming/Cargo.toml history/Cargo.toml history-app/Cargo.toml product/Cargo.toml product/ffi/Cargo.toml; do
  cargo test --manifest-path "$m" --locked --offline --all-targets -- --list
done > "$SCRATCH/test-inventory.txt"
```

The test inventory is the reference for "no test lost" in P1.4 and P2. If a
gate fails at baseline, record it and stop; do not start refactoring on a red
baseline.

**P0.4 Golden outputs.** Add `golden/` and one test per crate that regenerates
and compares, with `UPDATE_GOLDEN=1` to rewrite:

- snapshot report JSON for every capture under `tests/fixtures/` and
  `fixtures/semantics/`;
- streaming NDJSON event log for the same captures (default config);
- `pcap-product` NDJSON and TLV, and `pcap-depth analyze` output, for the
  product fixtures;
- history: `journal.bin`, `packets.idx`, `ranges.idx` and the
  `history-range.v1` and `history-app.v1` outputs for each history fixture;
- BGP: one sealed file per format (`PCBGP001`, `PCBMRT01`, `PCBBMP01`,
  `PCBMRT02`) built from existing synthetic sources, plus the JSON of
  `replay`, `query`, `policy`, `associate`, `changes`, `expectations` over
  them.

Store full content for outputs up to 64 KB and length plus SHA-256 above that.
Keep `golden/` under 5 MB. This replaces substring assertions as the guard
against structural drift.

**P0.5 Point agents here.** Change `AGENTS.md` "Review and continuation" to
point at this file instead of the 2026-10-02 review.

Exit: baseline green or failures recorded; golden test passes twice in a row
from clean; disk measured.

### P1 — One workspace, one entrypoint

**P1.1 Remove retired pins.** Delete `tests/TEST-MANIFEST.json`,
`scripts/update_test_manifest.py`, `scripts/static_check.py` and its gate.
Remove the literal test-count and workflow-text assertions in
`scripts/test_validation_frontier.py`. Remove tracked `evidence/*.json` (git
history keeps them) and replace the 13 hard-coded `.gitignore` entries with
`/out/`. Remove the doc-path pins in `scripts/package.py:79` and
`scripts/test_package_contract.py:49`.

**P1.2 Move to `crates/`** (pure moves). `src`, `tests`, `examples` →
`crates/snapshot/`; `streaming` → `crates/stream`; `history` →
`crates/history`; `history-app` → `crates/history-app`; `product` →
`crates/product`; `product/ffi` → `crates/ffi`. Then fix relative paths in
`include_bytes!`, `#[path]`, scripts, `scripts/mutation_check.py` anchors,
`docs/product/bgp-support-matrix.json` and `product/research/catalog.json`
(regenerate with `scripts/research_cases.py` and confirm the diff is paths
only).

**P1.3 Virtual workspace.** Root `Cargo.toml` with `members = ["crates/*"]`,
`exclude = ["fuzz", "tools/pcap-parser-oracle"]`, `[workspace.package]`,
`[workspace.lints]` (`unsafe_code = "forbid"`, the Clippy set from the
conventions table; `ffi` overrides the unsafe lint in its own manifest),
`[profile.dev] debug = "line-tables-only"`, the existing release profile.
`.cargo/config.toml` sets `build.incremental = false`. Delete per-crate
`[workspace]`, `[profile.*]` and lockfiles. Add `rustfmt.toml` and
`clippy.toml` (`msrv = "1.85"`).

**P1.4 One integration binary per crate.** In each crate set
`autotests = false` and add `tests/it/main.rs` that declares each existing
test file as a module. Do not edit test bodies. Helper name collisions do not
arise because each file becomes its own module. Compare
`cargo test -- --list` with the P0.3 inventory after stripping the module
prefix.

**P1.5 Feature profiles.** Keep running the product tests under the six
feature profiles (now one binary each). Add `cargo check --all-targets` per
profile so a profile that fails to build reports before tests run.

**P1.6 `scripts/check.py`.** One gate table, tiers `quick` (fmt, Clippy, debug
tests, Python unit tests) and `full` (adds release tests, doctests, feature
profiles, `check_cli.py`, `check_hardening_cli.py`, semantic cases, NDJSON/TLV
parity, linked ABI, live-denial build and run, mutation check, golden,
dependency-direction check, fuzz build, `cargo doc`). Receipts go to
`out/check/<sha>[-dirty]/`. Reuse `scripts/owned_process.py` for timeouts.
Delete `validate.py`, `validate_product.py`, `validate_followup.py`,
`validation_frontier.py` and their tests, `tools/evidence/qualify.py`, and
`hardening.yml`. Replace the remaining workflows with one that runs
`scripts/check.py full`. Rewrite the "Local checks" section of
`CONTRIBUTING.md` to the two commands.

**P1.7 Fuzz.** Merge the four fuzz crates into `fuzz/` with all 14 targets,
`libfuzzer-sys = "=0.4.10"`, and a committed lockfile. Fix the stale history
target. The `fuzz-build` gate runs
`RUSTFLAGS='--cfg fuzzing' cargo check --manifest-path fuzz/Cargo.toml --locked --offline`.
`libfuzzer-sys` is not in the local registry cache today; fetching it needs
the owner (D6). Until then the gate reports "skipped: dependency not cached"
and exits non-zero in `full`.

**P1.8 Archive dated documents** (pure moves to `docs/archive/2026/`):
`docs/CURRENT.md`, `DESIGN_GAPS.md`, `HARDENING_CANDIDATE.md`,
`VALIDATION.md`, everything in `docs/implementation/` except this file,
`docs/product/{STATUS,FOLLOWUP_STATUS,FOLLOWUP_QUALIFICATION,IMPLEMENTATION_HANDOFF,PLATFORM_ROADMAP,VALIDATION,BGP_PROFILE_EVIDENCE}.md`,
`docs/semantics/VALIDATION.md`, `docs/streaming/QUALIFICATION.md`. Create
`docs/STATUS.md` with three sections: what works, what is in progress, backlog.
Fix links. The full documentation rewrite is P10.

Exit: `scripts/check.py full` passes from a clean `target/`; `target/` is
under 8 GB afterwards (measure and record; if not, find out why before
continuing); test inventory matches; goldens unchanged.

### P2 — Test support and parity

**P2.1 `crates/testkit`.** No dependencies. Modules: `capture` (pcap and
pcapng builders with snap length and timestamps), `packet` (Ethernet, VLAN,
IPv4, IPv6, TCP, UDP builders and an independent checksum), `bgp` (message
framer, OPEN, UPDATE, MRT, BGP4MP, BMP builders, parameterised so existing
byte layouts can be reproduced), `json` (a small parser and path accessor),
`scratch` (temp directory under `CARGO_TARGET_TMPDIR`, removed on drop), `cli`
(binary runner), `hex`, `golden`. Move `tests/support/tiny_capture.rs` in and
delete its five `#[path]` includes.

**P2.2 Replace helper copies** crate by crate. Where a consolidated builder
would change bytes that a test pins
(`product/tests/bgp_mrt_scaling_contracts.rs:1042-1047`,
`bgp_bmp.rs:207-210`, `bgp_profile_properties.rs:38`), parameterise the
builder to keep the bytes. Re-baseline a pin only in its own commit with the
reason.

**P2.3 Typed assertions.** Replace every Python subprocess in Rust tests with
`testkit::json`. Then convert JSON-key substring assertions to path lookups,
starting with the files that had the Python scripts.

**P2.4 Organise by behaviour.** Dissolve
`history/tests/feedback_regressions.rs`, both `continuation_feedback.rs`,
`bgp_imported_analysis_feedback.rs`, `deep_nonbgp_feedback.rs`,
`bgp_phase1.rs`, `tests/hardening.rs` and `tests/streaming_handoff.rs` into
modules named for the behaviour under test. Remove verbatim duplicate tests
(`atomic_aggregate_uses_first_accepted_occurrence_on_fresh_replay`, the two
`cli_generation.rs`, the duplicated Modbus read-mapping test).

**P2.5 Parity harness.** `crates/stream/tests/it/parity.rs` runs every
checked-in capture through the snapshot engine and through the stream engine
with a window large enough to avoid cuts, and compares a normalised typed
view: per-flow chunk hashes and gaps, Modbus pairs, DNP3 confirmation
candidates, diagnostic kinds. Differences must match a row in an allowlist
table. Seed the table with the documented differences
(`docs/streaming/CONTRACT.md:9-15,41-45,63-68,109-111,137-139,159-161`) and
with a `known_divergence` row for each undocumented one found (expected: the
DNP3 confirmation blocking rule, the DNP3 limits source at
`streaming/src/plugin.rs:1703-1709`, UDP DNP3 selection, diagnostic names).
Each `known_divergence` row names the package that removes it.

Exit: `cargo test --workspace` runs with `PATH` stripped of Python; test
inventory accounts for every removed duplicate; parity harness green with its
table; goldens unchanged.

### P3 — Kernel extraction

All of P3 is moves plus re-exports; no behaviour change.

**P3.1 `crates/core`.** Move `error`, `limits`, `time`, `sha256`, `checksum`,
`json`, `provenance`, `capture`, `writer`, `wire`, `fragment`, `tcp`,
`publish` from the snapshot crate. The snapshot crate re-exports them under
their old paths so downstream code compiles unchanged.

**P3.2 Layers.** Move `streaming/src/network.rs` into `core::layers`
unchanged (error strings included). `stream` re-exports it. Switch `history`
to the core path and remove its dependency on `stream`.

**P3.3 Evidence projection.** Move the `EvidenceBytes` → JSON projection
(`events::Evidence::bytes`) into `core::provenance`. Switch the 12 product and
BGP call sites.

**P3.4 Shared primitives.** Add `core::codec` (lift
`history/src/codec.rs`), `core::hex`, one bounded streaming `JsonWriter`
(replacing the five bounded encoders and the copy in
`bgp_mrt_store_output.rs`), `core::cli` (argument cursor over `args_os`, exit
codes), and extend `core::publish` with directory fsync and staged multi-file
publication. Do not switch callers yet except where trivial; P4–P6 switch
them.

**P3.5 Migrate imports, delete re-exports.** Change downstream crates to
import from `pcap_evidence_core`, then remove the re-exports from the snapshot
crate.

Exit: dependency-direction gate passes for `core`, `stream`, `history`;
goldens unchanged.

### P4 — One transport pipeline

**P4.1 Tunnel path in scope identity.** Replace the
`(Scope, Vec<String>, TcpHeader, PacketId)` tuple
(`network.rs:662-667`) with a typed `TunnelPath` inside `Scope`. Tunnel hop
identity is built from fields, not `Debug` text. Keep the v1 string rendering
as an explicit `fn v1_label()` used only by history until P4.5.

**P4.2 `core::reassembly`.** One component owns the reassembler, the prefix
verdict cache and the TCP loss witnesses. Replace the two closures on
`push_with_invalidation` with a returned `ReassemblyEvent` enum and a
`PrefixInspector` trait. Replace `observer.is_none()` with an explicit
`Mode::{Replay, Observing}` argument. Split `tcp.rs` into
`tcp/{assembler,generation,loss}.rs` and `fragment.rs` into
`fragment/{set,quarantine,prefix}.rs`. Replace the test-only thread-local
counter with a `ReassemblyStats` value the caller can read. Port
`engine/fragments.rs` and the streaming glue onto it and delete both.

**P4.3 `core::pipeline`.** One `LayerWalk` with a `PacketObserver` trait
(packet disposition, diagnostic, datagram, TCP segment, flow result,
link-layer frame) and an `EvictionPolicy` trait. Port the snapshot engine
(policy: never evict), then the stream runner (policy: the window logic from
`runner.rs:1070-1159`), then history. Introduce `DiagnosticKind`; each driver
keeps a small table mapping kinds to its v1 strings so output does not change
yet.

**P4.4 One TCP ownership core.** Extract owner-candidate tracking from
`src/tcp.rs` behind a policy trait. Rebuild `history/src/state.rs` on it with
the epoch layer on top. Parse the TCP header once.

**P4.5 History engine/3** (*behaviour change*, needs D3). Journal notices
become a closed enum with structured fields. Persist a `ReplayProfile` holding
every byte-affecting limit and constant. Derive the engine identity from a
constant next to the record definitions. Delete the checkpoint records
(or implement resume if the owner asks). Introduce a `Workspace` type that
owns layout, quota and sealing. Make `RangeReport` typed with `json()` as its
projection and delete `typed_range_impl.rs`. Add a generator script for the
sealed fixtures and regenerate them as `*-v3`. Then delete the "v1 ordering"
branches from `core::fragment`, the merged GRE error in `core::layers`, and
`v1_label()`.

**P4.6 Remove dead surface.** `refine_reassembly_extent`, `snapped_tcp`,
`ErrorCode::FragmentConflict`, and any `TcpTracker` hook left without a
caller.

Exit: no header parsing outside `core`; the three old drivers are gone; parity
table has no transport `known_divergence` rows; goldens unchanged except the
history files regenerated in P4.5.

### P5 — One protocol model

**P5.1 `crates/protocols` API.** `ProtocolId`; a checked `Reader` cursor;
traits `Probe`, `Framer` (stream bytes → units), `Decoder` (unit → typed
message), `Session`, `Correlator`, `Projection`; one `Field`/`Issue`/`Status`
model replacing `protocols::Decoded`, `deep::Report` and
`semantics::Report`.

**P5.2 DNP3.** Move `dnp3`, `semantics::dnp3`, `semantics::dnp3_workflow` and
`correlate::dnp3_confirmations` into `protocols::dnp3::{link, transport, app,
objects, workflow, confirm}`. Split the 476-line decoder into link, transport
and application state machines. One function table (resolve function 31
against IEEE 1815 and record the choice in the test). Make messages opaque
(AD-5) and delete `verified_fragment_witness` and the other re-verifiers. The
tests that mutated public fields are replaced by `compile_fail` doctests.
Delete the product object table and Group 70 parsers
(`product/src/deep/dnp.rs:17-115,435-568`); `dnp_file` reconciles the typed
objects.

**P5.3 Modbus.** `protocols::modbus::{mbap, pdu, transaction}`. One MBAP
framer. A typed `Summary` replaces the `modbus-pdu-v2:` token round trip.
Replace the `PARSES` counter with returned stats.

**P5.4 Product families.** For each of BACnet, CIP/ENIP, IEC 104,
TPKT/COTP/S7/MMS, OPC UA, fieldbus (PROFINET, EtherCAT, POWERLINK), Zigbee,
IEC 61850, and the IT protocols: merge the framing code, the depth decoder and
the continuation framing into one module exposing frame, decode and session.
One BER reader. The framing grammar and the decoder grammar are the same code,
so the PROFINET DCP, MSTP and COTP CR/CC branches become reachable. Session
state (IEC 104, BACnet, DNP3 file, COTP, OPC UA chunks) lives in the protocol
module, so `pcap-depth` and the history continuation path give the same depth.
For each orphan in A18: wire it to a caller with a test if a contract document
describes it, otherwise delete it.

**P5.5 One registry.** `protocols::registry` builds from trait objects. The
stream `Registry` and product `FramingPlugin` become thin wrappers; remove the
`protocol == "modbus"` branches and the protocol-specific fields on `Output`.
The snapshot engine dispatches through the same registry, stores the selection
in its result, and stops recomputing it at report time. `ApplicationData`
becomes a per-protocol typed result behind the trait.

**P5.6 One correlator per protocol** (*behaviour change* for streaming). Both
drivers call the same correlator. Adopt the snapshot blocking rule for DNP3
confirmations. Use configured limits in both. Remove the corresponding
`known_divergence` rows and document any difference that remains intentional
in `docs/streaming/CONTRACT.md`.

**P5.7 Link-layer hook.** Product link decoders run from the
`PacketObserver` link-frame callback with bytes in hand. Delete the
`ProductSink` re-read and the per-packet re-hash; keep `PacketMap` only for
materialising spans on request.

**P5.8 Typed events.** `Event.data` becomes a typed payload enum whose
`json()` is byte-identical to today's. `DeepSink` and other in-process
consumers read typed fields. Split `DeepSink::augment` into one observer per
family; BGP glue moves out in P6.

**P5.9 Fold `history-app` into `history`.** Its parser dependency is now
`protocols`. Keep the binary name. One `GenerationId` type with `FromStr`.

Exit: `history` no longer depends on `product`; no protocol field offsets
outside `protocols`; parity table has only documented rows; goldens unchanged
except the streaming outputs named in P5.6.

### P6 — BGP crate

**P6.1 Move.** Create `crates/bgp` depending only on `core`. Move files into
the tree below; `product::deep::bgp_*` re-exports stay until P6.9.

```text
bgp/src/
  model/     prefix, path_id, attrs, source, message, status
  wire/      frame, open, update, attributes, nlri, layout
  session/   observer
  rib/       adj_rib_in, txn, charge, legacy/candidate_state
  import/    context, mrt/{container, ranges, bgp4mp_replay}, bmp/{container, replay}
  store/     captured, mrt_blob, bmp_blob, mrt_stream, archive/, projection/
  persisted/ open, rows, policy, associate, query, profile, analysis/
  analysis/  policy, association, replay
  render/    route_evidence_v1, candidate_state_v1, claims
  budget.rs  util.rs  cli/
```

**P6.2 Deduplicate helpers** into `util.rs`: canonical key sort (×5), SHA-256
hex validation (×5), JSON accessors (×4), `RouteStatus` strings (×4),
overflow-add (×6), event accessors (×3).

**P6.3 Typed model.** Publish `Message` and `DecodedUpdate`; turn
`interpretation`, `repetition`, `disposition` and the 65 status literals into
enums. The v1 JSON becomes `render::route_evidence_v1`, byte-identical because
`observation_sha256` hashes it. Internal consumers switch to typed values.
`Observation::from_normalized` remains only for JSON read back from a stored
journal.

**P6.4 Break the cycle.** Move `ImportContext` and related types into
`model`. `import::mrt` and `import::bmp` call a `pub(crate)` wire API instead
of being children of the decoder. Remove every `#[path]` child and
`use super::*` across module boundaries.

**P6.5 One session owner, one reducer.** The session observer supplies layout
context to the wire layer. `AdjRibIn` is the reducer; `CandidateState` moves
to `rib/legacy` behind a projection. One `PathId`, one prefix type, one
`ApplyStatus`.

**P6.6 Budget.** One `Meter` and one JSON-size walker in `budget.rs`, with a
charge table per owner that keeps today's formulas (the exact and one-below
tests in `bgp_session_rib_policy.rs`, `accounting_tests.rs`,
`bgp_producer.rs` and `bgp_replay_accounting_vectors.py` pin them). One
`Profile` derives the four limit structs. One definition of the 64 MiB ceiling.
Fix the journal write/read limit mismatch.

**P6.7 Storage.** `PCBMRT01` and `PCBBMP01` use `core::sealed::blob` with
magic, domain string and label policy as parameters, byte-identical. The BMP
label control-character check is added as a named bug fix with a test.
`PCBGP001` and `PCBMRT02` use `core::codec` and the shared chain helpers.
Replace the union `VerifiedStore` with a `SourceReplay` trait and one
`open(path, profile)` used by the library and the CLI. Replace the
entries × versions × observations loop and the `position(ptr::eq)` scans with
maps built at load. Publish through `core::publish`; create the workspace
directory only after the input has been accepted.

**P6.8 CLI.** `bgp::cli` with one file per subcommand on `core::cli`.
`pcap-depth bgp …` delegates. The flag-compatibility matrix becomes a table.

**P6.9 Remove re-exports** from `product`; `product::deep` keeps only the
depth sink and its BGP observer.

**P6.10 Fuzz targets** for BGP wire decode, MRT container, BMP container and
store readers.

Exit: `cargo test -p pcap-evidence-bgp` passes on its own; `product` contains
no BGP module; no `Json` parameter in `bgp` outside `render` and the stored
journal reader; goldens unchanged except the BMP label fix.

### P7 — Types, errors, limits (sweep)

P4–P6 apply the conventions to the code they touch. P7 finishes the rest.

- **P7.1 Error model** per the conventions table. No code matches on
  `error.field`.
- **P7.2 Enums** for every remaining `&'static str` code, status and reason.
- **P7.3 Limits.** Split `Limits` into per-layer structs validated once.
  Remove per-packet `validate()` calls. Remove the silent overrides in
  `StreamConfig`. Apply AD-9 defaults (history 1 TiB defaults go).
- **P7.4 Public surface.** Default to `pub(crate)`; `#[non_exhaustive]` on
  public enums and result structs; `cargo doc` builds without warnings.
- **P7.5 Claims.** The always-false claim fields (about 116 emissions, 33
  keys) come from one `claims` table per schema at render time; delete the
  in-process re-checks of them.
- **P7.6 Lint ratchet.** Remove every `#[expect(clippy::too_many_lines)]` and
  `too_many_arguments` by splitting the function. The list in A12 is the work
  queue.

Exit: zero `#[expect]` for the two lints; goldens unchanged.

### P8 — Output schemas v2 (*behaviour change*)

One commit window. Snapshot report and stream events move to v2 with one span
encoding, one packet and timestamp encoding, numbers as numbers (replaced by the
integer rule; see the P8 row of Progress), and one
diagnostic and transaction vocabulary from the shared enums. Stream events
carry codes instead of error text. `product-framing` and `depth` schemas are
brought in line with what the code emits. Every schema file under
`docs/schemas/` is validated against the golden outputs by a `check.py` gate;
schemas with no producer are deleted. Regenerate goldens; the commit message
lists each schema id that changed.

Exit: schema gate passes for every schema; parity harness compares the two v2
outputs directly instead of through a normalising view where they now agree.

### P9 — Python, JavaScript, desktop

- **P9.1** `pyproject.toml` with formatter and linter configuration (needs D6
  to install the tool); format the tree in one commit, lint fixes in a second.
- **P9.2** One import root. Move `owned_process` under `tools/`. One test
  root and one discovery command. Fix `tools/evidence_tool.py`.
- **P9.3** One fixture-builder module replacing the five `checksum` and three
  `pcap` copies; every generator gets a `--check` mode wired into `check.py`.
- **P9.4** Delete the scripts listed in A18.
- **P9.5** Desktop web: split `app.js` into readable ES modules and format
  `style.css`, with no build step; keep `app.test.mjs` and `model.test.mjs`
  green. Research routes become optional so the server runs without
  `product/research/`.
- **P9.6** Research tooling moves to its own `check.py research` tier.

Exit: `scripts/check.py full` passes; no Python line over 100 characters
outside data tables.

### P10 — Documentation

Target tree: `README.md` (what it is, build, test, run, crate list),
`ARCHITECTURE.md` (section 3 of this file rewritten as description, with the
crate graph and the pipeline), `CONTRIBUTING.md`, `CHANGELOG.md`,
`SECURITY.md`, `docs/STATUS.md`, `docs/LIMITATIONS.md`, `docs/PROTOCOLS.md`
(one matrix generated from `ProtocolId`), `docs/REFERENCES.md`,
`docs/contracts/{streaming,history,semantics,dnp3,modbus,depth,ffi}.md`,
`docs/bgp/`, `docs/formats/`, `docs/schemas/`, `docs/adr/`,
`docs/archive/`. A `README.md` per crate.

- Strip slice notes, receipts, hashes and counts from the contract documents
  (`docs/API.md:1-191`, `DEPTH_CONTRACT.md:3-57`, the BGP documents marked for
  rewrite in the audit).
- Move the `ENGINEERING.md` policy decisions into ADRs; the rest goes to the
  archive.
- Replace `bgp-support-matrix.json` and its path-pin test with a generated
  table or delete it.
- Add a `docs` gate to `check.py`: links resolve; no commit hash, PR number or
  date pattern outside `docs/archive`, `docs/adr` and `CHANGELOG.md`.
- Move this plan to `docs/archive/` when P10 is complete.

Exit: docs gate passes; `AGENTS.md` points at `ARCHITECTURE.md` and
`docs/STATUS.md`.

## Progress

Updated as packages land on `main`. Deviations from the package text are
listed so the next reader does not look for something that was not built.

| Package | State | Notes |
|---|---|---|
| P0 | done | Baseline: both old validators passed; 1308 tests. Goldens are driven by `scripts/golden.py` (676 cases) and the `golden` gate rather than one Rust test per crate, so they also cover the binaries end to end. |
| P1 | done | `scripts/package.py` and its test were deleted instead of edited: `git archive` replaces a source packager that needed a tracked manifest. `check.py full` from a clean `target/`: 21 gates, 5 minutes, 2.1 GB. Code-path references inside the remaining documents are stale until P10. |
| P2 | done | `crates/testkit` (no deps; capture, packet, tiny_capture, dnp3, modbus, bgp (message, OPEN, UPDATE, MRT TABLE_DUMP_V2/BGP4MP, BMP), sha256, strict JSON with path lookups, scratch, cli, hex). Snapshot, stream, history, history-app and product tests use it; the feedback/hardening/handoff files are dissolved by behaviour (product: `bgp_imported_analysis/`, `bgp_wire_grammar/`, `continuation_parser/`, `deep_sessions/`). No Rust test runs Python: `cargo test --workspace --all-targets` passes with Python off `PATH`. The product comparator cross-checks moved to `tools/tests/test_product_native_compare.py` (runs the debug `pcap-depth`; `script-tests` now needs `test`), and the occurrence-reference schema check to `tools/tests/test_product_schemas.py`, which validates outputs the Rust test pins under `crates/product/tests/fixtures/schema_samples/` (`UPDATE_SCHEMA_SAMPLES=1` rewrites them). `native_per_field_exports_reach_python_comparison_with_tamper_controls` became `native_per_field_exports_are_sealed_for_every_comparison_case`. No duplicate was removed: the two `cli_generation.rs` files test different binaries, the two `atomic_aggregate_uses_first_accepted_occurrence_on_fresh_replay` (`product/tests/it/bgp_bmp.rs`, `bgp_mrt_bgp4mp_replay.rs`) feed BMP and MRT, and the two `modbus_read_mapping_retains_conditional_boundary_and_both_witnesses` (`snapshot`, `stream` `tests/it/semantic_pipeline.rs`) drive different engines. Product P2.2/P2.3 (finished 2026-12-04): no product test hand-frames a BGP message, OPEN, UPDATE, attribute, MRT record, BGP4MP/TABLE_DUMP_V2 body or BMP message any more (testkit::bgp; thin private wrappers that only delegate keep their names); every replaced builder was compared byte for byte with the old one over the parameters its file uses (temporary tests, not committed), so no pin moved and testkit needed no new parameter. No product test uses `std::process::Command` (all runs go through `testkit::cli`). `"key":value` substring checks on JSON output are strict parses with path lookups, or `any_member`/`count_members`/`find_all` (whole-document member search) where the path varies; each `!contains` became the same whole-document absence on the parsed value. Left on purpose: byte patches that make a testkit-built or `fixtures/bgp_producer.hex` layout malformed or variant (lengths, marker, ORIGIN, VRF distinguisher, interface, the `announce_two` withdrawal splice); two key-form substrings, `bgp_evidence.rs` (`"complete":true` absent from a failed export's possibly partial output) and `bgp_session_rib_policy.rs` (the canonical encoding's leading `{"candidate_set_fingerprint_sha256":` byte prefix); about 225 bare-token `contains`/`matches` checks (status words, issue codes, digests, schema names, stderr/usage text), which are not key-form and were not converted. Test count unchanged (1448). Parity harness: `crates/stream/tests/it/parity/` compares 67 captures over 25 facets; 28 allowlist rows (1 documented, 6 for P4, 21 for P5). |
| P3 | done | `crates/core` holds error, limits, time, sha256, checksum, json, provenance (with `Evidence`), capture, writer, wire, fragment, tcp, publish, layers (was `stream::network`), codec, hex, `JsonWriter`, cli, staged publication. P3.5: snapshot no longer re-exports core modules, `Error`/`ErrorCode`/`Limits`/`Result`, `dnp3`/`modbus` or the `semantics` path module; every crate, test, example, fuzz target and document imports `pcap_evidence_core` or `pcap_evidence_protocols`. Still re-exported: `protocol::{Dnp3Probe, ModbusProbe, ...}` and `correlate::{Dnp3ConfirmationCandidate, ...}`, which sit inside snapshot modules with their own items (P5.5 moves dispatch). History no longer depends on stream; snapshot is only its dev-dependency. `core::cli::Exit::of` follows the convention table, not today's per-tool codes: switching a tool to it is a behaviour change. |
| P4 | done | `core::tunnel::{TunnelPath, TunnelHop}` is the last field of `Scope`; hops order by their v1 label so every map keyed by scope or path keeps its order. `v1_label()` is also used by the stream output (`tunnel_path`, `encapsulation`), not only by history, because those strings are part of the golden output. `layers::TcpWitness` replaces the tuple. `core::reassembly::Reassembly` returns a `Push` (retraction, outcome, `ReassemblyEvent`s) and `Retired` sets; a `TcpPrefixClassifier` (`DirectTcp` for snapshot, `TunnelledTcp` for stream) carries `WitnessRules` that keep three rules on which the engines differed: whether an arrival needs its own header, whether it outlives an unidentified prefix, and whether completion resolves an earlier rejection. Caching also differs (snapshot keeps only reversible verdicts). The snapshot glue test moved to `engine/reassembly_tests.rs` in the port commit. P4.3: `core::pipeline::LayerWalk` is the only packet walk; snapshot, stream and history supply a `PacketObserver` and an `EvictionPolicy` and parse no headers. Deviations: the policy owns the transport state below the walk (it receives loss witnesses as `ReassemblyEvent`s, TCP segments and UDP datagrams), so the stream's window logic is its policy `Windows` in the stream crate, snapshot uses the generic `NeverEvict` (one tracker), and history uses `PassThrough`. Drivers still own the record loop and the order of `finish` (snapshot retires fragments before the tracker, stream after the windows). The remaining differences are `WalkConfig` fields: `Decoder::Direct` vs `Layered{max_tunnel_depth, max_scope_hops, rejected_tunnel_udp, transports}`, `loss_witnesses` (off admits fragments without prefix classification), and per-path `Contexts{max, overflow, fragments_only, on_error}`. `DiagnosticKind` covers what the walk reports; diagnostics raised inside the stream's window policy (clock reversal, window budget, tracker reset) stay strings there. P4.3 needed no history format change. No parity rows removed: the P4 rows now name configuration, not separate code. P4.6 removed `TcpTracker::refine_reassembly_extent`, `wire::snapped_tcp` and `ErrorCode::FragmentConflict`. P4.4: `core::tcp::ownership` (`Control`, `Handshake`, `OwnershipPolicy`, `owner()`) is the one owner search; the tracker (`FlowOwnership`) and history (`EpochOwnership`, epochs on top) are policies, and `TcpInput` parses its header once into private fields. P4.5 (engine 3, the history behaviour change): `notice::Notice{kind: NoticeKind, frames}` and `state::Reason` are persisted as codes, not strings; the key stores the tunnel path as typed hops (core gained `TunnelPath::from_hops`); the header body is `model::ReplayProfile{config, capture, walk}`; `journal::ENGINE = 3` gives the magic `PCHIST03`; checkpoint records and `--checkpoint-records` are gone (D7); an abort record holds an error code; source and disk defaults are 1 GiB (AD-9); `workspace::Workspace` owns layout, quota and the seal; `query::RangeReport` is typed. `scripts/history_stores.py` builds the two notice captures and runs the debug `pcap-history` to write their `-v3` stores, so the `fixtures` gate now needs `test`. Deleted: fragment `Mode` with its replay-only refusal order, and `Reassembly::replay` (now `admit`, which also records enclosing contributors). Kept: the merged GRE checksum/reserved-field error and `TunnelHop::v1_label()`, both pinned by stream golden output; core's fragment and link-frame codes stay `&'static str` and history maps them to enums. Deviation: `Workspace` does not use `core::publish::Staged`, because the seal record already marks a complete journal and an unsealed `journal.bin` must keep its name for `recover`; staging would need a keep-partials-on-failure mode in core. history-app's output default is 1 GiB (AD-9); `--max-output-bytes N` sets a larger one. Review fixes: `journal::Reader` decodes every record body (a re-hashed malformed notice, abort or seal is refused by open, verify and recover); `tools/history_native.py` re-reads the source under the stored capture limits. Accepted as designed: `FragmentReassembler::push` now classifies before refusing for capacity (the replay-only order was deleted with engine 3; no production caller besides history). Fixed: with that mode gone, `NoInspection` still scheduled inspection, so quarantined sets retained bytes; `PrefixInspector::active` restores retaining none. `fragments_per_set` is capped at the notice frame cap (4096). **P4 (b), with P5.6:** the snapshot walk decodes tunnels when configured (`Config::tunnels`, `--tunnel-depth N`): `Decoder::Layered` at the stream's options, the fragment budget shared by the tunnel contexts, layered-only diagnostics under the stream's names, `tunnel_path` on packets and scopes and a `metadata_observed` disposition. Default output unchanged (new golden cases `snapshot/analyze-tunnels`). Parity runs the snapshot with `Tunnels::default()`; the GRE and tunnelled-TCP rows are gone, the timestamp rows are P8 names, the UDP payload row is documented. |
| P5 | P5.1–P5.9 done | `crates/protocols` (`pcap-evidence-protocols`, depends on core only): `api::{ProtocolId, Reader, probe, traits, report}`, `dnp3::{link, transport (private), app, objects, workflow, confirm, probe, opacity}`, `modbus::{mbap, pdu (crate-private), transaction, fields, probe}`. Snapshot keeps `pub use` re-exports at `dnp3`, `modbus`, `semantics::*`, `correlate::dnp3_confirmations` and `protocol::{Dnp3Probe, ModbusProbe}`; stream, product's DNP3/Modbus glue and the fuzz targets import protocols directly; history does not depend on it. DNP3: one decoder split into link, transport and application state machines driven in the old order; one function-code table (31 = ACTIVATE_CONFIG, a request outside the workflow subset, IEEE 1815-2012 Table 4-1; `protocols/tests/it/dnp3_functions.rs`); `LinkFrame`, `ApplicationFragment`, `ApplicationMessage`, `Dnp3Result` and the witness types are opaque, and `verified_*` became `message_direction`/`fragment_witness`, which keep only checks about the evidence itself. Eight snapshot tests that forged public fields were replaced by 36 `compile_fail` blocks in `dnp3::opacity` (rustdoc on stable does not check their error codes; each was compiled once by hand and fails with exactly E0616/E0451). Modbus: one MBAP framer (`mbap::Mbap`, also used by the stream framer, product continuation, the field envelope and the probe); `ModbusPair` carries typed `Summary` values and the report projects them directly, while the token functions stay for the stream plugin API and a test holds both forms equal; `PARSES` is replaced by `ModbusResult::stats()`. Traits implemented: `Probe` (both probes), `Framer` (`Mbap`, `dnp3::link::LinkFramer`, and from P5.4 `iec104::ApduFramer`, `iso::TpktFramer`, `opcua::ChunkFramer`, `cip::EncapsulationFramer`), `Correlator` (`dnp3::confirm::Confirmations`), `Projection` (`report::Report`); `Decoder` and `Session` have no implementation yet (the depth sessions return one report per unit, which `Session::push` cannot carry). Not done: Modbus messages still have public fields and `MessageBinding` re-checks them; Group 70 file objects are still read three times (`dnp3::objects`, `dnp3::depth`, `dnp3::file`: different accepted layouts and error vocabularies); `workflow::link` re-parses a frame's raw bytes for its field projection; the snapshot and stream DNP3 confirmation correlators were separate until P5.6. No parity rows removed by P5.1–P5.4. **P5.4:** the product depth decoders, the depth model, reassembly, continuation, the BER reader and the product framers moved into `protocols`, one module per family (`bacnet`, `cip`, `iec104`, `iso`, `opcua`, `fieldbus`, `stp`, `iec61850`, `dnp3::{depth, file, continuation}`, `modbus::registers`, plus depth-only `zigbee` and framing-only `it` and `industrial`), each family with `frame`, `depth` and, where it has stream state, `continuation`; framers return a protocol-free `framing::Frame` and product's `Protocol::decode` names it. Product keeps `deep::sink`, `deep` re-exports for history-app (until P5.9), the registry, binaries and CLI. Shared grammar, each surface mapping a typed defect to its former error: one BER walker with a depth profile and the framing subset (`ber::{parse, envelope}`); IEC 104 APDU framer and control field; TPKT framer and S7 header; UA chunk framer; ENIP encapsulation framer and CPF item reader (also used by `IoSession`); BACnet NPDU walker and APDU header table (service fields reuse the framer-accepted walk); EtherCAT frame header and datagram; STP BPDU kinds; IEC 61850 APDU header; DNP3 depth reads `dnp3::objects::shape` (Groups 0, 34 and the CROB stay outside its subset). Continuation state moved to `iso::continuation::Tsdu`, `dnp3::continuation::Transports` and `opcua::continuation::Channels`. Equivalence: BER by a committed differential test (`protocols/tests/it/ber_profiles.rs`); the other merges by scratch differential oracles against the replaced code (not committed) and the DNP3 table exhaustively over all 65,536 pairs. A18 orphans: register maps wired through `Context.register_map` and `decode("modbus.modelled")`; `cip::depth::IoSession` kept with tests but no production caller (bindings are caller-supplied and the pinned `pcap-depth` usage has no input for them); `process_image` and the IEC 61850 GOOSE `Observer` deleted (no contract); `CotpSession`, `ApplicationSequence` and the BACnet cut functions kept (contract text and tests). Still per surface: COTP TPDU classification (the envelope accepts only DT with EOT), CIP message header and EPATH readers, BVLC handling and BACnet tag readers, PROFINET/POWERLINK (the envelope reads only header octets), UA message types; the IEC 104 and BACnet depth sessions are not used by the continuation path because that would add fields to history-app output. **P5.5:** `protocols::registry::Registry<E>` holds trait-object entries in registration order (unique nonempty names, a maximum, `Refusal::{Name, Full}`) and `detect` checks each probe result against one contract (`Violation`); entries implement `Detector` (protocol-bound; `ProtocolId` is one through `ProtocolId::probe()`) or are a `dyn Probe` under its probe name. Snapshot: `protocol::ProbeRegistry<E>` wraps it; `Application: Detector` (`id`, `decode(&Direction) -> ApplicationData`) has the DNP3 and Modbus entries (the Modbus role rule moved there, reading `Config::ports(ProtocolId)`); `engine::analyze` builds the registry once, dispatches each single selection through it and stores every `detection::Selection` in `Analysis::selections()`, which the report reads instead of reclassifying. Stream: `Registry` wraps `registry::Registry<dyn AnalyzerPlugin>` and `ProtocolDetector` is `registry::Detector`; the `protocol == "modbus"` branches and `Output`/`Context` protocol fields (`modbus_ports`, `dnp3_confirmations`) are gone. A plugin supplies `pairing()` (a `Pairing`: compatibility, `Competing` evidence, reuse rule, verdict fields, issue key), keeps window state with `Output::retain` for `close_window`, defers units with `Output::defer` for `emit_deferred`, and reads configured ports from `Output::ports`. Built-ins and correlators moved to `plugin/{builtin,correlate}.rs` in a pure-move commit. Product `FramingPlugin` is an entry of that registry unchanged (it already implemented only the detector and analyzer traits). Deviations: `ApplicationData` stays a closed typed enum produced per protocol by `Application::decode`, with `has_diagnostics`/`message_packets` on it; a `dyn` result would need downcasts in report, correlate, parity and about 40 test sites, which belongs with P5.8/P7. The transaction correlators stay per driver: unifying them changes `golden/depth` (pcap-depth runs the stream registry), which this package may not change. Goldens byte-identical. **P5.6** (streaming behaviour change): the stream DNP3 plugin retains each TCP decode and its window close runs `dnp3::confirm::Confirmations`, the snapshot correlator (one flow per session, window and TCP generation); `ConfirmationInput` gained `ambiguous`/`boundary_verified` (snapshot passes false/true), whose exclusion and status rules moved from the deleted stream correlator (`correlate_dnp3_confirmations`, `Dnp3StreamingConfirmationRecord`). Streaming now blocks a flow's groups on an unverifiable fragment, reports `unverified_fragments`, uses the snapshot's finer exclusion reasons, and uses configured limits: the stream DNP3 decoder starts from the configured native limits (was `Limits::default()`) and the correlator uses the configured `max_correlation_checks`/`max_protocol_messages` with the decoder's application byte budget. `close_window` takes the `StreamConfig`. Deviations: the correlator verifies every fragment of a retained decode again (the decoder already verified the confirmation-relevant ones), and a window retains its whole `Dnp3Result` per TCP decode until it closes. `golden.py --update` changed no file (no golden case has a confirmation candidate). Parity: the DNP3 confirmation verdict-name row became `Documented("115-127")` (status vocabulary only); remaining 28 rows: 2 documented, 6 P4, 20 P5. The 20 P5 rows are transaction verdict names, Modbus role/unpairable rules, HTTP/1 detection and Modbus issue names, all outside P5.6's DNP3 confirmation scope; they wait on a transaction-correlator merge that may change `golden/depth`. Open: P5.8; `ApplicationData` behind a trait. Deferred (output change): STP depth decodes MSTP BPDUs but the STP envelope framer still refuses them, as before the move, so MSTP depth is reachable only through `depth::decode`, not from a capture. Round-2 review fixes: every public whole-unit framer starts with `framing::admit` (empty → truncated, above `MAX_FRAME` → `protocol_input` limit; `tests/it/framer_admission.rs`); the family continuation modules are crate-private so `Tsdu` and its peers are reachable only through `depth::continuation::Parser`; `iec104::control` is crate-private (it indexes under the framer's length precondition); BACnet NPDU and EtherCAT datagram readers refuse an offset outside the unit before adding to it; a register-map field partly outside the observation on either side is noted `model_field_not_fully_observed` over the observed octets. **P5.9:** `crates/history-app` is gone: its library is `history::application` (parser from `protocols::depth`, not `product`), its binary is `crates/history/src/bin/history_app.rs` and still builds as `pcap-evidence-history-app`, and its tests are `history/tests/it/application/`. `history` depends on core and protocols (snapshot only as a dev-dependency). `history::GenerationId` (`FromStr` accepting either case, `Display` lowercase) replaces the two copied hex parsers and is the generation type of `History::{generations, range, evidence_range, evidence_page, extent}`, `RangeReport::generation` and `application::Request`; index rows keep raw octets. **P5.7:** `stream::EventSink::emit_packet(event, &CapturedPacket)` carries each `Packet` event's captured bytes (with `PacketId`, link type, data offset, exact time and the one SHA-256 the runner computes for `packet_sha256`) through the sink chain; `Emitter::packet` calls it before any other event about the packet, the default forwards to `emit`, and `Meter` counts it once. `ProductSink` runs `layer::decode` on those bytes right after forwarding the packet event: its source `File`, seek/read, JSON field parsing and re-hash are gone, and neither `pcap-product` nor `pcap-depth` opens the capture a second time for it. `PacketMap::record` writes its 65-byte row from the carried bytes and digest (no read, no hash), and the Zigbee packet decode uses the same bytes. Source re-reads now happen only in `PacketMap::span` (materialising a span on request; checked against the row digest → `SourceMismatch` "packet no longer matches producer") and the whole-file hash `PacketMap::create`/`verify_source` (at start and at `DeepSink::finish`). The per-packet re-read was what compared analysed bytes with the file, so `DeepSink::finish` now takes `Summary::source_sha256` and refuses (`SourceMismatch`, `depth_source`, "capture changed during analysis") unless it equals the start hash. A packet event delivered through `emit` (without bytes) is refused (`Invariant`) by both sinks rather than skipped. Deviation: the hook is on the packet callback, not `PacketObserver::link_frame`, because the walk calls `link_frame` only for non-IP frames it recognises as metadata (link type 165 and refused frames never reach it), and the supplementary events must stay directly after the packet event, before timestamp/snaplen diagnostics, and outside the meter's `degraded_events` count for the output to be byte-identical. `pcap-product` no longer detects a capture modified during the run (no second read exists to disagree; its output derives from the bytes named by `source_sha256`). Remaining: in `pcap-depth`, link-layer and message events still have their spans materialised from the source by `DeepSink` (they carry evidence spans, not bytes, until P5.8). Goldens byte-identical (676). **P5.6, transactions** (behaviour change for both engines; changes `golden/depth` and `golden/product`, which embed the stream engine): `protocols::transaction::correlate` is the one request/response correlator. A protocol implements `Pairing` (key, side, admission with a typed `Single` reason, summary compatibility, reuse rule, whether transport loss blocks pairing, competing-evidence prefixes); `Dnp3Pairing` and `ModbusPairing` live in `protocols`, the stream's `RecordPairing` covers the other plugins' message records. The result is a typed `Verdict` per transaction; the snapshot (`correlate::v1_vocabulary`) and the stream (`correlate::stream_v1`) each render it through one table, names unchanged until P8. Snapshot: one call over the capture, budgets shared by DNP3 and Modbus. Stream: DNP3 and Modbus correlate their retained messages at plugin window close (Modbus with the window's issues as competitors, charged as checks by `Budget::competitors_as_work`); the generic record correlator calls the same function. Rules: R1 a Modbus role comes from the configured port only; R2 every message that cannot pair is a one-message transaction with a typed reason (stream gained these); R3 Modbus with transport loss is `modbus_transport_discontinuity`, never paired (stream: replaces the uncertain-payload ambiguity flag); R4 DNP3 pairs across loss with an unverified boundary and an unmatched side is `incomplete` / `{response,request}_may_lie_in_transport_loss` (snapshot `dnp3_split_{gap,conflict}` changed; the stream had withheld every DNP3 verdict because its flow-wide `ambiguous` flag counted gaps and conflicts, now `Context::ambiguous_beyond_loss`); R5 the stream raises the snapshot's Modbus issue names, a truncation with `cut_at`. Boundary rule for DNP3 pairs in both engines: the stream's (SYN anchor, no gap, conflict or reconstruction error). Parity: 15 rows, 5 documented, 10 P8 (names only). **Round-3 review fixes** (Astra; Neon's quota was exhausted, so this round had two reviewers): a DNP3 verification or correlation budget failure aborts the stream capture (`Output::abort`) instead of becoming an issue that leaves one side to be judged unanswered; a DNP3 pair on a flow with transport loss of any kind, uncertain payload ownership included, is `candidate_unverified_boundary` in both engines; the snapshot confirmation adapter passes each application's start-boundary evidence (it passed `true`) and an unverified confirmer is `ambiguous` before `unmatched_confirmation` is considered; one stream window has one transaction budget (`transaction::Spent`) across the record, DNP3 and Modbus correlators; a deferred stream unit's issues draw on the window's event allowance; a message without a role is `unclassified_messages`, never a response (golden change in 11 GRE cases, which carry unknown-role Modbus); `CapturedPacket` is read-only with its digest computed from its bytes, and `ProductSink`/`DeepSink` refuse (`SourceMismatch`) a packet that `CapturedPacket::check` does not bind to its event; Modbus groups order numerically by key (documented and pinned); fewer fragment sets than tunnel contexts is a configuration error in both engines; a clean supported metadata packet is not a diagnostic; `pcap-history` is the history crate's `default-run`. Sol's round-3 review confirmed six of these independently and added two: the snapshot now treats a flow anomaly (capture clock reversal, unavailable packet time) as an ambiguous correlation context for transactions, as the stream does (not for confirmations: timestamps are not confirmation matching inputs; round 4 made the stream follow the same rule); the stream DNP3 decoder's limits are the configured native limits narrowed by the analyzer allowance, never raised by it. A parity test runs both engines over the review reproductions (uncertain payload, midstream confirmation, clock reversal). **Round 4 (Astra and Sol, on b5c4fb7..0fb8f3f; all findings verified in code, each fixed with a regression test):** a stream analyzer's budget failure (`LimitExceeded`) aborts the capture instead of becoming a protocol issue (Sol: `dnp3_split_valid.pcap` with `--application-bytes 20` produced `unanswered_in_window` for the request whose response hit the limit; it now ends `capture.aborted`; two tests that expected a budget issue event now expect the failure, one of them was hiding a `dnp3_link_semantics` limit hit at `max_protocol_messages = 2`); a single message with a role and key kept out of pairing for a reason that leaves it a possible counterpart competes with its key's group in its flow, so the group is `ambiguous` instead of an absence verdict (`Single::could_be_the_counterpart`); DNP3 `MessageClass::Unknown` has no role (`unclassified_messages`); one confirmation context rule in both engines (transport loss in either direction, or competing analyzers in the stream; clocks are not inputs), which removes the divergence recorded in round 3 (`stream/tests/it/semantic_pipeline.rs::both_engines_apply_one_confirmation_context_rule` pins the original, response-removed and clock-reversed captures); the snapshot's public `correlate::transactions` and `dnp3_confirmation_candidates` take `BoundaryEvidence` (`Flows` or `AttestedByCaller`), and a missing flow is no longer a verified boundary; `CapturedPacket` carries the raw `Timestamp` and `check` compares it; the default `EventSink::emit_packet` and `DeepSink::emit_packet` check the pair before anything else; `Network::Link` data counts as open-ended for `Event::extend`, and `Event::json` now returns `Result` and refuses extensions that no longer fit replaced data; ProductSink flags every `capture.complete` (count only on the typed one); DeepSink's BGP boundary reason reads an open event's `reason`/`policy`; the MRT stream visitor drops the typed UPDATE (keeping its rendering) before the row is admitted, so the retained-bytes charge covers what is held (structural; no test observes allocation). Goldens 678/678 unchanged. Remaining gap: a non-budget analyzer error mid-window is still a protocol issue, and messages it prevented from decoding are not known to the correlator. **P5.8 typed events:** `Event.data` is `events::Payload`, one variant per shape the stream emits (capture start/complete/abort, metadata, `PacketObserved`, `Network`, `Reassembled`, `FlowStart`/`FlowEnd` with a typed `FlowKey` that replaces the runner's private key, stream chunk/gap/conflict, `Detection`, `Message`, `ProtocolIssue`, `Transaction`, `Dnp3Confirmation`, `Diagnostic`, `Boundary`); `Event::kind()` follows from the payload. `protocol.message` data is `Message` (DNP3 link, application message, unmatched fragment and confirmation fragment, Modbus, TLS record). Each `json()` renders the old bytes in the old order: goldens 678/678 unchanged; `stream/tests/it/event_payloads.rs` compares every variant with the `Json::object` construction copied from 576b21a; and a local sweep of the base and new `pcap-stream`, `pcap-product` and `pcap-depth` binaries over the 139 fixture captures (695 runs, five option sets) gave identical bytes. Sinks add fields through `Event::extend` (namespaces `depth_`/`product_`, never over a data field, object data only; rendered after the data). JSON key reads of event data in the sinks: DeepSink 21 `get` lookups (with 11 `number` and 1 `is_true` conversions) → 0, ProductSink 0 → 0; ProductSink's four key-scanning `set` writes are three extensions and one typed field (`CaptureComplete.events`). `CapturedPacket::check` compares the typed packet fields (frame, record offset, data offset, link type, time, digest, captured length) and refuses a packet event whose data is not a typed packet (`SourceMismatch`). DeepSink is one observer per family behind a `Family` trait (zigbee, IEC 104, DNP3, BGP, the unit decoders, BACnet), with the BGP glue in `deep/sink/bgp.rs`; the conversion and the split are one commit, because the old JSON lookups do not compile against the typed `Event`. Deviations: open-ended data stays JSON and is named so: `Payload::Open` (`Event::open`), `Message::Plugin` (whatever a plugin passes to `Output::message`, including the built-in DNS, HTTP/1, QUIC, DHCP, DHCPv6, SMB2 and TLS ClientHello messages and the product registry plugins) and the `issue_with` fields; projections another crate owns are carried rendered (core link and transport metadata, protocol reports and workflows, product link layers, Modbus read mapping/disagreeing fields); `Metadata.kind` and a detector match's `strength` keep their Debug rendering. DeepSink does not read open-ended data: a plugin-built `flow.start` gives BGP no endpoints, a plugin-built gap or conflict had boundary reason `unspecified` (round 4: its rendered `reason`/`policy` is read again), a `dnp3` message not of the typed shape gets no DNP3 depth; ProductSink does not rewrite the count of an open `capture.complete` (round 4: it still gets the supplementary-events flag), and refuses (instead of skipping) an extension on non-object data. Remaining: type the built-in `Message::Plugin` messages and the nested projections as their crates expose typed reports; the BGP glue moves with P6. |
| P6 | done; the P6.5 and P6.7 deviations since remediated | P6.3/P6.5: `model/{attrs,message,path_id,prefix,source,status}`, `render/{candidate_state_v1,route_evidence_v1,semantic_identity}`, `session/{decode,layout,observer}`, `rib/legacy/{candidate_state,candidate_state/journal,projection}`. `session::decode::decode_message` returns a typed `Message` (`MessageDetail::{Open,Update(DecodedUpdate),Notification,Keepalive,RouteRefresh}`) carrying its pinned `route_evidence_v1` JSON; the captured pipeline reads session events from the typed detail. `model::status` holds the vocabulary enums with `as_str()`: `Interpretation` (10), `Repetition` (3), `AttributeDisposition` (6), `UpdateAction` (4), `UpdateDisposition` (6), `PeerRelationshipBasis` (2), `As4Status` (9), `EnvelopeDefect` (3), `OpaqueNlriKind` (6), next to the existing `SourceKind`, `RouteAction`, `PeerRelationship`. P6.3 typed observation: `Observation::from_message` builds a decoded message's observation from the typed `Message`, which now carries its source `Evidence` and the `Limits` it was decoded under. The tree, input and retained charges still run over the rendered v1 projection (same node accounting and `observation_sha256`). The journal reader's limit checks are typed checks in the reader's order. The complete-identity LARGE_COMMUNITY count is the one reader-only reject that a decoded message can reach (the decoder does not cap those tuples by `elements`); decoder caps under the same limits imply the rest. A differential unit test and the `bgp_wire` fuzz target pin agreement with `from_normalized`. `from_normalized` and its validators live in `rib::legacy::candidate_state::journal`; the candidate-state writers live in `render::candidate_state_v1`; `budget.rs` states that every JSON charge is defined over a rendered document. P6.3 imported replay: MRT/BMP replay events carry a typed record beside the rendered event (`import::event::{Bgp4mpEvent, BmpEvent}`: kind, `ParseStatus` (17 values), session, generation, direction, `AffectedScope`s, next generation); `source_context`, `source_event_kind`, `continuity_cuts`, `rib_support::{quarantine_event, reset_native_scopes, bgp4mp_reset_generation}`, `event_affects_session` and the BMP event match read the record, and the rendered event stays what is retained, charged and printed. A replayed BGP4MP/BMP UPDATE is an `ImportedUpdate`: the rendered envelope beside its source, import context, span-cleared routes with their semantic identities, occurrence inventory, message, attribute section, ATOMIC_AGGREGATE and the `Limits` it was replayed under. `Observation::from_imported_update` builds its observation like `from_message`: tree, input and retained charges over the rendered envelope (same `observation_sha256` and node accounting), the reader's other limit checks typed in its order, the message-closure errors kept, cross-field checks by construction. It uses the update's own replay limits: a limit sweep showed that the reader's decoded-AS_PATH checks are implied only under the replay's limits (after a default replay, at `elements` 3 the reader refused `bgp_as_path_values` and the typed path accepted). Generation boundaries and TABLE_DUMP_V2 RIB entries have typed constructors too: `import::context::imported_boundary` renders an `ImportedBoundary` (context, boundary, record id, time, limits) and `Observation::from_imported_boundary` builds it, in `ImportedObservation::observation` (BMP; the boundary's observation is now built there, not at replay) and the MRT archive; `MrtBatch::rib_entry` renders the final route once (`render::route_evidence_v1::{rib_entry, rib_entry_attributes}`, no patching) into an `ImportedRibEntry` and `Observation::from_imported_rib_entry` builds it in the archive and in `normalize_rib_entry` (the stream path). Both keep the tree, input and retained charges over the rendered envelope and repeat every other reader limit check, so they agree with `from_normalized` under any limits, not only the rendering ones. Evidence: the tests below count boundaries from MRT and BMP replays (profiles: 652 MRT, 1366 BMP; sweep: 624, 1668; all accepted, since rendering already charged them), `typed_observation_matches_under_other_limits` (boundaries and entries rendered under the default limits, built under every swept limit: 4202 boundaries, 2593 accepted, five rejection classes; 34380 entries, 20169 accepted, six classes), `rib_entry_observation_matches_its_journalled_envelope` (5 families × 12 attribute mixes over 3 peers and 400 one-entry mutations; profiles: 2611, all accepted) and `..._across_limits` (21228, 1830 refused `report_bytes`), and `rib_entry_renders_the_patched_envelope` (the former patching path kept under `cfg(test)`: 22009 envelopes byte-identical, 7840 unsupported by both, 16783 refused with the same error by both). Evidence for UPDATEs: `imported_observation_matches_its_journalled_envelope` (the captured corpus and 300 mutations per session, each mutation in a fresh session; MRT unestablished, AS4+IPv6 and two-octet sessions, BMP with and without peer up; 8 limit profiles; 1210 updates, accepted and five rejection classes) and `..._across_limits` (every limit swept in steps of at most a quarter, 5301 updates); a temporary oracle in the constructor, not committed, agreed on all 2206 imported updates built by the product BGP tests and the goldens (all accepted). Since done: the `bgp_mrt`/`bgp_bmp` fuzz targets assert typed == journalled observations through the `fuzzing` feature (`pcap_evidence_bgp::fuzzing`), which keeps the replay crate-private. Since fixed: a replayed BGP4MP/BMP UPDATE whose final attribute envelope is malformed is refused at replay (`wire::parse_replayed_update`, `bgp_attribute_envelope`), which quarantines that session's update instead of failing the archive. Association: a `Selection` enum and `Frozen::reselect` replace `replace(&mut Json, key, Json)` (the same in-place edit, so the same charge order); the report schema comes from `InternalKind`, not from re-reading each entry's `side`. `Json` parameters (signature scan of `crates/bgp/src` without `render/`, tests included): 137 at `f77f0fe`, 126 now (with return types: 271, 257). By class: (a) readers of stored or caller input: the journal reader (27), the `persisted` readers and the query matching over retained route evidence (`route_attributes_match`; `extended_match` reads the stored raw `value_hex`), `model::source::*::from_json`, `FeedRecord`/`RouteEvidence::from_normalized`, `SelectionNote::from_source_event`, the reference of `ImportedSourceEvent::new`, the boundary context of `Observation::reset`, the `util` accessors; (b) charges over rendered documents: `budget`, the producer, replay, association (`freeze`, `inspect`, `reference_count`), `analysis::replay`, `persisted`, `adj_rib_in`, `Observation::finish`; (c) writers outside `render/`: `finish_imported_update` and `event_json` (MRT replay), `session::decode::set`, `import::context::{replace, finish}` (the public `normalize_imported`, `normalize_with_context` and `normalize_boundary` return JSON), `parse_open_imported` (pre-rendered source and evidence embedded in the OPEN witness), the policy argument of association `report_json`, the `analysis::policy` and `mrt_blob::output` writers, `cli::stream::write_json`, `util::canonical_json`; (d) six test helpers. TABLE_DUMP_V2 RIB entries and MRT/BMP generation boundaries no longer pass through `from_normalized` in process (see above). `AttributeRange::value` and `RouteObservation::{attributes, attribute_identity, semantic_identity}` stay `Json`: they are retained evidence projections that are compared and printed as JSON (`from_imported_update` reads `AttributeRange::value` to pick the MP values the reader re-decodes). `SessionObserver` (event reducer) and `session::layout::SessionState` (wire layout context) stay separate types. Kept apart on purpose: `RoutePathId`/`PathId` (`Unknown` exists only in reducer keys; `From` converts), `Prefix`/`PrefixIdentity` (binary vs text address; ordering is by text, unsupported families have no bytes; `Prefix::identity()` converts, `PrefixIdentity::json` is the one writer), and `RibApplyStatus`/`SessionApplyStatus`/`CandidateApplyStatus` (different variants and spellings; each owns `as_str`). All three pairs were unified since (see the P6.5 deviation below). `AdjRibIn` no longer names `CandidateState`; `rib::legacy::projection` holds the bridge. The "65 status literals" count was not reproduced. `crates/bgp` depends only on core; `product::deep::bgp_*` paths are aliases (two small facade modules for `bgp` and `bgp_import`). Deviations: the depth `Limits` and `bad`/`need`/`be16`/`be32` moved to a new `core::depth`, since BGP shares them with `deep`. `wire` keeps the parsers in `wire/{mod,producer}.rs`, not the planned leaf files, and re-exports the model types. A top-level `pipeline/` (captured pipeline, session manager) keeps `session` below `rib`; `model::source` holds the import context types, while `ImportedSourceEvent` and the native-continuity carrier sit in `import::context` because they carry RIB types. Store projections stay children of their store (no `store/projection/`); `bgp_evidence` is `persisted::evidence`. `RouteStatus` names live on the enum, not in `util`; the MRT/BMP projection's coarse table stays separate. BGP integration tests stay in product (P6.9). P6.6: `bgp::budget` has one `Meter<N>` (check-then-commit, `admits`/`settle` for all-or-nothing owners), one pre-order JSON walk with a `JsonCharges` table per owner (each keeps its formula), one `MAX_SOURCE_BYTES` and one `Profile` that derives `MrtLimits`, `BmpLimits`, the state `Limits` and `EvidenceLimits` (the former `pcap-depth` formulas). Named fix: every captured-journal read uses `Profile::default().state()` (`replay`/`state`/`export`/`query --session` used per-unit defaults). P6.7: `core::sealed` (`Format` = magic, version, domain, error vocabulary; `LabelPolicy`; `Bounds`; `digest` for chains) frames `PCBMRT01`/`PCBBMP01` byte-identically; named fix: the BMP reader applies the printable-label rule (`bmp_label`). `PCBGP001` bodies use `core::codec` through a wrapper that keeps its errors; `PCBGP001` and `PCBMRT02` chains use `sealed::digest`. Deviation: `PCBMRT02` is big-endian and streamed, so it keeps its field codec. `store::open(path, maximum, &ReplayLimits, options)` returns `Replayed`; `SourceReplay` covers receipt, replay document, session query and export. Deviation: `VerifiedStore` stays (it loads through `store::open`) and still holds per-kind fields; the occurrence search uses scope maps built at load and indexes instead of `ptr::eq`. Named fix: `import-mrt`/`import-bmp` create the workspace after `prepare` accepts the source. Deviation: BGP output is not published through `core::publish::Staged`, whose mode (0600), failure cleanup of partials and error fields (`output`) differ from the BGP commands' (`bgp_output`, partial kept); the one BGP `--output` writer is `cli::publish`. P6.8: `bgp::cli` (one file per subcommand; `chronology`/`window` share `sequence`; `stored` holds the shared flag set and the `ANALYSIS`/`REPLAY` flag tables) on `core::cli::ArgCursor`; `pcap-depth bgp` delegates with its own usage error; exit codes stay 4/2, not `Exit::of`. No `#[path]` children remain. P6.9: the `product::deep::bgp_*` aliases and facade modules are gone; product source and tests import `pcap_evidence_bgp::<path>`. P6.10: fuzz targets `bgp_wire` (decode determinism and fresh-session equality), `bgp_mrt`, `bgp_bmp` (batch parse determinism) and `bgp_store` (`store::open` on hostile bytes behind each magic); 40 s uninstrumented smoke each, no crash; no coverage-guided campaign run. Review fixes (95a5b68..d5d914c): `SourceReplay` write methods hold the output to `Output::total`; `core::sealed::Sealed` borrows the source it sealed. Since fixed: the DNP3 confirmation adapter charges one unit of work per application before building its input (`snapshot::correlate::dnp3_confirmation_candidates`). **Completion (P6.3, P6.5, P6.7):** TABLE_DUMP_V2 entries and caller generation boundaries have typed constructors (`ImportedRibEntry`/`Observation::from_imported_rib_entry`, `ImportedBoundary`/`from_imported_boundary`), so `from_normalized` no longer builds those entries and boundaries. It still reads back, to validate it, the envelope that `normalize_with_context` renders (`import::context::finish`). The route-evidence writers, `finish_imported_update` and the member upsert (`render::set_member`) live in `render/` (the module is `render::route_evidence_v2` since the BGP v2 ids). Deviation (P6.5): `PathId`/`RoutePathId`, `Prefix`/`PrefixIdentity` and the three apply-status enums stay separate. `Unknown` exists only in reducer keys; a text prefix identity orders by its text and covers families with no byte form; the apply statuses have different variant sets and spellings, so one type would need conversions that lose those distinctions. Since done: one `PathId` (a reducer key carries `Option<PathId>`, `None` while the ADD-PATH layout is unresolved, ordered last by `path_id::key_cmp`), one `Prefix<A = Vec<u8>>` (`Prefix<String>` is the reducer key) and one `model::status::ApplyStatus` (13 variants; each reducer's subset is documented, not enforced by the type). Deviation (P6.7): only the route-evidence writers moved to `render/`; the other output documents (about 75 schema-id writers) stay with the module that owns their data. Since done: every BGP output document is built under `render/` (`render/{store,persisted,analysis}/`, `render/{import,pipeline,session}.rs`); owners keep computation, limits, charges and streaming loops, and goldens are byte-identical. BGP outputs follow the integer rule since the v2 ids; the one exception is the evidence rows (`evidence-row.v1` and `.v2`, one per comparison mode), whose MRT `seconds`/`microseconds` (u32) stay decimal strings so the rows are byte-stable for the research tool. Since done: the rows are `evidence-row.v3` and `.v4`, with `seconds`/`microseconds` as numbers. |
| P7 | P7.1, P7.3, P7.4, P7.5, P7.6 done; P7.2 folded into P8 | **P7.4:** `unreachable_pub = "warn"` is a workspace lint (the clippy gate denies warnings): every `pub` item is reachable from its crate root, and the 102 that were not (about 27 in library code: DNP3 transport and app internals, the OPC UA, ISO and DNP3 continuation parsers, one stream correlate item, one BGP replay item; the rest in test support) became `pub(crate)` via `cargo fix`. `cargo doc` already runs with `-D warnings` in the doc gate. Declined: `#[non_exhaustive]` on public enums and result structs. No crate is published or consumed outside this repository (owner, 2026-12-03), so the attribute would protect no outside caller; across the workspace's own crates it would force wildcard arms that silence the exhaustiveness check the protocol and verdict matches rely on. The C ABI in `crates/ffi` is the external surface and has its own tests. P7.6: no `too_many_arguments` remains in the workspace (`Row`, `ExportPlan` (public, the argument of `export_verified_sequence`), `RowClass`, `SourceEventIdentity`, `HeldBase`/`SourceEventDraft`, `ObservationParts`, `EventTotals`, dnp3 `Segment`, test `Leg`). `too_many_lines` is a pedantic lint the workspace does not enable, so A12's `#[expect]` list was already empty. P7.3: history-app's output default is 1 GiB with `--max-output-bytes N`. **AD-9 defaults (golden change, rule: no size budget defaults above 1 GiB; a larger one is an explicit flag):** `StreamConfig::max_source_bytes` 2^61−1 → 1 GiB (echoed by every `capture.start`, so 232 stream/product/depth goldens change in that value and the hash chain and byte counts that follow from it, nothing else); `pcap-product --max-output-bytes` 1 TiB → 1 GiB and new `--max-source-bytes N`; `pcap-depth analyze` output and BGP journal 8 GiB → 1 GiB and new `--max-source-bytes N`; stored BGP commands' `--max-journal-bytes`/`--max-output-bytes` 8 GiB → 1 GiB; `MrtStreamLimits.store_bytes` and `EvidenceLimits.store_bytes` 2 GiB → 1 GiB. History's source/disk defaults were already 1 GiB. Counts (`max_packets`, `work`) are not byte budgets and are unchanged. `StreamConfig::reader_limits` keeps its two replacements (input size = `max_source_bytes`, record count unbounded because records are released as read) and now documents them; the echoed `container_limits` never showed either. Tests: `product/tests/it/source_budget.rs`. The per-layer split and the per-packet checks are recorded under **P7.3 validation** below. **P7.5:** `bgp::render::claims` holds 52 tables, one per object kind: the schemas that carry it and its claim keys in output order, every value `false` (28 keys in bgp; the plan's "33" was not reproduced, as five candidate keys are operational facts, not claims: `decoder_generation_advanced`, `candidate_admitted`, `occurrences_merged`, `resume_cursor_supported`, `route_action_created`). Renderers name the table at the position the claims sit: `claims::object!([..., ..claims::OPEN_DETAIL, ...])` and `claims::members!` expand to the old member order; the streaming writers call `Projection::claims`; the captured route-evidence decoder sets `CAPTURED_ROUTE_EVIDENCE`. Literal claim emissions in bgp non-test code: 122 (plus the decoder's 7-key loop) before, 0 after; history-app's one (`complete_endpoint_history_claimed`) comes from `application::COMPLETE_CLAIMS`. Goldens byte-identical. Re-checks: none deleted, because all four guard stored or caller-supplied JSON; each now takes its keys and values from the tables: the stored-journal reader (`ROUTE_EVIDENCE` required, `CAPTURED_ROUTE_EVIDENCE` optional; named tightening: the optional check now also refuses a non-false `attack_established` or `negotiation_established`, it covered five of the seven keys), `ImportContext::from_json` (`IMPORT_CONTEXT`, `IMPORT_CLOCK`; `from_normalized` reads stored journals only: TABLE_DUMP_V2 entries and boundaries have typed constructors since P6.3's completion), the replay feed guard (four tables, the same 13 keys; pinned by `preflight_preserves_structural_reference_and_authority_rejections`) and the association tree walker (`ASSOCIATION_REPORT`, the same 8 keys). The readers' `exact_keys` lists still name the claim keys as document shape. Tests (`render::claims::tests`): every bgp and association-input object in the goldens and in in-process samples (stores, replays, session queries, stream receipts, persisted queries, expectations, receipts) that carries a claim key sits at a listed (schema, path) and carries exactly one of its tables' runs, in order; one generated test per table that it was matched; every claim false and made once per object; the four readers refuse exactly their tables' keys. Left as data, not tabulated: `PolicyResult.{endpoint_rib_established, propagated_route_established}` (a test sets one true to reach the terminal oracle), `MrtBatch.source_authenticated` (asserted by product tests), and issue-string arrays such as `route_candidates_are_not_endpoint_state`. After P5.8: the depth sink's claims come from `product::deep::sink::claims` (`DEPTH_OUTCOME`, `BGP_OUTCOME`, `PIPELINE_RECEIPT`, appended as each object's last members) and `flow.start`'s from `stream::FLOW_START_CLAIMS`; `product/tests/it/rendered_claims.rs` holds every stream, product and depth golden to `false` for those keys (each key occurs). Remaining, moved to P8 (each v2 schema gets its claims table when it is defined, so these outputs are not converted twice): protocols (`device_effect_established` in the depth model, report, CIP service, DNP3 file and Modbus field renderers), snapshot's confirmation candidate (`device_effect_established`, `acceptance_established`, `normative_conformance_certified`) and history's pipeline summary (`complete_application_history`, `endpoint_truth_established`). **P7.1:** no production code branches on `Error.field` (control flow uses `ErrorCode` and typed outcomes); `tools/tests/test_error_field_control_flow.py` holds it over the production text of `crates/*/src` (each `#[cfg(test)]` item skipped, forms split across lines matched). The first version of this row said the rule was met while two multi-line `matches!(error.field, …)` branches remained, which the line scanner missed (review round 5, Sol): the stream's TCP window rollover now takes `core::tcp::Capacity` from `TcpTracker::try_ingest_with_packets`, and history-app's page retry takes `query::Page::OverBudget` from `History::evidence_page` (a dead `report_bytes` label that history never produced went with it). Declined: reshaping `Error` into `{ kind: ErrorKind, offset: Option<u64>, context }` with a `LimitKind` enum. The labels are stable output identifiers, not control flow (P8 renders them as `field` next to the code); the enum would rename about 556 labels at about 1,300 sites with no behaviour change. **P7.2:** folded into P8, whose shared transaction and diagnostic vocabularies are the enums that reach output. **P7.3 validation:** limits are checked once, where the state that holds them is built: `StreamAssembler::new`, `FragmentReassembler::{new, with_prefix_cache}` and `core::reassembly::Reassembly::new` return `Result` and refuse limits that fail `Limits::validate` (`ErrorCode::Usage`, `limits`); their per-segment and per-datagram re-checks are gone, as is the snapshot's per-datagram check (`datagram::analyze_udp` is `pub(crate)` under the engine's once-validated configuration; the public `decode_dnp3_datagram` keeps its entry check). Test: `hostile_inputs::reassemblers_check_their_limits_once_when_built`. Declined: splitting `Limits` into per-layer structs. Some fields are read by more than one layer (`max_records` also bounds protocol report, DNP3 object and Modbus field counts; `max_correlation_checks` bounds the TCP tracker and the correlators; `max_application_bytes` the DNP3 and Modbus decoders), so a split would first have to name new budgets and change the echoed configuration and goldens, for a type-level gain and no behaviour change. Declined after reading the bounds (not measured): separate TCP budgets. The tracker's unretained headers are capped by `max_records`, which is exact (at most one header per capture record), and by `max_flows` × `max_segments_per_flow`; the stream engine builds one tracker per window with `max_segments_per_flow` = `window_packets` (2048 by default), so the record cap never binds there; loss checks share the name and size of `max_correlation_checks` but are counted per tracker. `StreamConfig::{reader,tracker,fragment}_limits` are documented derivations of echoed stream budgets, not silent overrides. Not started: P7.4 public surface. |
| P8 | done | Snapshot reports and stream events are v2; no v1 writer remains. Ids changed: `analysis.v2`, `event.v2` (hash domain `pcap-evidence/event/v2`), `inspect.v2`, `packet.v2`, `index-verification.v2`, `semantic-subset.v2`, `modbus-alternatives.v2`, `depth.v2`, `history-app.v2` (domain `pcap-evidence/history-app/v2`). **Integer rule** (replaces this package's "numbers as numbers": JSON consumers, the desktop JavaScript included, cannot hold 64-bit integers exactly): a value whose Rust type is 32 bits or narrower is a JSON number; `u64`/`i64`/`usize`/`i128` are decimal strings, small `usize` indexes (application, flow, message) included, because no concrete reason to except them was found. `core::json::Integer` and `Json::int` implement it; the rule follows the type, so a wire length a decoder had widened to `usize` was retyped to its wire width (DNS rdlength, DHCP/DHCPv6 option length, SCTP chunk length, radiotap length, SMB2 next-command offset) rather than rendered as a string. **Encodings:** one packet reference `{frame, record_offset}`, one span (the stream's flat five members), one evidence object (`core::provenance::Evidence`; the snapshot keeps optional `hex`), one timestamp `{unix_ns, raw: {ticks, resolution_code, offset_seconds}}`, an interface clock `{resolution_code, offset_seconds}`. **Vocabularies:** `transaction::Verdict::{status, reason}` is the one transaction table (`v1_vocabulary` and `stream_v1` deleted; statuses from `core::status::EvidenceStatus`); the DNP3 confirmation verdict is typed (`ConfirmationVerdict`) and renders through the same status set; `core::pipeline::DiagnosticKind::as_str` names every packet diagnostic in both engines, and the stream now tells `timestamp_absent` from `timestamp_not_exact_nanoseconds`. The parity harness compares the two v2 outputs directly: the P8 allowlist rows, the DNP3 naming row and the Display-text parser are gone; only documented rows remain. **Codes, not text:** errors are `{code, field}` (`Error::json`) in packet rejections, diagnostics, analyzer-failure issues, unverified DNP3 confirmation fragments, `capture.aborted`, semantic-subset and modbus-alternatives failures, the depth sink's failure object and history-app's `analysis.aborted`; `capture.metadata` kind, detector strength, endian, parse mode, overlap and checksum policy are `as_str` tables. Consumers updated: `tools/evidence` (index, differential), `tools/desktop` worker, `tools/research` adapters, `scripts/check_cli.py`. No sealed history fixture contains a changed id; `history_fixtures.py`/`history_stores.py --check` pass unchanged, so none was regenerated. **Claims (P7.5 remainder):** `core::claims::{Claims, members, all_false_and_unique}`; `protocols::claims::{REPORT, DEVICE_EFFECT}` for the depth model, protocol report, CIP service, DNP3 file and Modbus field renderers; `snapshot::report::CONFIRMATION_CANDIDATE`; `history::pipeline::SUMMARY_CLAIMS`; the depth sink and `flow.start` tables use the same type. `rendered_claims.rs` checks nine keys over the snapshot, stream, product, depth, history and history-app goldens (each present, each only `false`); new golden case `snapshot/analyze/dnp3_confirmations`. **Schemas:** `docs/schemas/` holds one file per kept id (README lists producers); the superseded v1 event and semantic files and `product-framing-v1` are deleted; the BGP and research files moved there unchanged. `tools/schemas.py` validates exactly the keywords the files use (standard library; `jsonschema` left `requirements-dev.txt`); the `schemas` gate (`scripts/check_schemas.py`, quick and full) validates every golden output whose id has a file, every NDJSON line against `$defs/line`, and fails a file no golden output reaches unless `tools/tests` covers it with pinned samples or vectors. New golden cases `snapshot/{index,verify-index,packet}` produce `packet.v2` and `index-verification.v2`. **Deviations:** directions stay numbers (0 or 1, as the stream's `u8`). Product framing stays `product-framing/2` with string numbers: `Frame::num` takes `u64`, so the rule as typed gives strings and no byte changed; depth `wire_unsigned`/`wire_signed` and semantic `unsigned` values are `u64`/`i64` likewise. BGP outputs keep their ids and their own span/packet encodings (`{start, end, packet_start, packet: {capture, frame, record_offset}}` with numbers; since done: `bgp.captured-source-event.v5`/`.v6`, the last ones, use the core span); their journal and record hashes changed only because the event bytes did. History's journal `NoticeKind` keeps its persisted typed codes. The stream CLI's stderr error line still prints error text (stderr, not a report). Product `state_cut:{reason}` stays one composite code. **Left at P8:** schema files for the BGP import/replay/query outputs, the history store outputs (`history-generations`, `history-range`, `history-summary`) and `depth-run.v1` (since done: every id a command-line tool writes has a schema file); moving the BGP outputs to the v2 packet/span encodings (since done); open protocol data (`protocol.message`, `network.observed`, `protocol.issue`, depth field values) is checked only for the integer rule, not per protocol; an unfinished DNP3 transport reassembly is not a correlation competitor (CONTRACT names the gap). **Review fixes (round 5):** a kept-out message competes only within its capture (`Admission.capture`; unknown capture competes everywhere) and only as a possible counterpart (`Admission.counterpart`: DNP3 requests and responses, Modbus messages without a capture), and it also blocks unique pairs; `ApplicationData::DecodeFailed {protocol, capture, error}` replaces `ModbusFailed` and covers DNP3, making the failed flow's groups and confirmation context ambiguous; the product framing drain aborts on `LimitExceeded` as the stream contract says; the stream and depth sink read at most `max_source` bytes and name `source_bytes` past it; `capture.metadata` carries `detail` (`RecordKind::fields`, shared with `inspect`); the semantic-subset witness is the core evidence object; DNP3 CROB values follow the integer rule and its claim comes from `protocols::claims::CONTROL_OPERATION`; DNP3 file sizes keep their wire widths; `Json` lost `From<u64>`/`From<usize>`, so the BGP and history v1 outputs named `LegacyNumber::number` explicitly (byte-identical; since removed: history and BGP moved to the integer rule with new ids, and every golden id has a schema file); the desktop container-only worker emits `pcap-evidence.container-inspection.v1` under its own hash domain with its own schema file, validated by `tools/tests/test_product_schemas.py`; the schemas gate fails an NDJSON output with an unparsable line; the error-label scanner skips only `#[cfg(test)]` items (539 more lines scanned, no violation); new golden fixture `enip_cip_service.pcap` covers CIP service observations, now in `product-framing.v2`. **Review fixes (round 5, Sol):** a supplied flow binds to an application only when its directional stream carried every packet the application cites (a foreign flow at the same index made a midstream confirmation a `candidate`); 32 depth renderings of `u8`/`u16`/`u32` wire values that were strings are numbers (found by a compiler probe; two goldens changed, EtherCAT `logical_address` and GOOSE `seconds`; CIP, DNP3 file, OPC UA and STP sites had no golden case; since covered by depth golden cases for `enip_cip_service`, `dnp3_file_status`, `opcua_read` and `stp_mstp`), and signed values stay strings; the inline claims of `capture.complete`, product framing, EtherCAT, IEC 104, Modbus register fields and connected CIP messages come from tables (`CAPTURE_COMPLETE_CLAIMS`, `FRAMING_CLAIMS`, `protocols::claims::{PROCESS_STATE, EXECUTION, PHYSICAL_EFFECT, CONNECTION_CONTEXT}`), history-app's table has the `Claims` type, and `rendered_claims.rs` checks 15 keys plus 3 unreached; operational facts (`cross_window_*_retained`, `complete_source_binding`, `all_protocol_gaps_closed`, `decrypted`) stay inline. Tests reproduce Sol's DNP3 budget case (`max_application_bytes = 7`) and OPC UA oversized chunk; the OPC UA test and the flow-binding test were run against the pre-fix code and fail there, the DNP3 one was not. |
| P9 | done | ruff 0.17.6 pinned in `scripts/requirements-dev.txt`, `python-lint` gate, one import root (`scripts.…`, `tools.…`), one test root `tools/tests`, one fixture builder with `--check` for six generators, desktop page split into ES modules, research catalog optional, `research` tier. |
| P10 | done, with the directory reshuffle declined | `scripts/check_docs.py` is the `docs` gate (25 gates): every tracked Markdown link resolves (archived files excepted, they keep their bytes); outside `docs/archive/`, `docs/adr/`, `CHANGELOG.md` and `AGENTS.md` no date, pull-request number or token git resolves to a commit. `bgp-support-matrix.json` and its path-pin test became the hand-maintained table in `BGP_COMPLETION.md#support-matrix`, whose shape (13 areas, unique IDs, `open`/`partial` only, code and test links) `tools/tests/test_bgp_support_matrix.py` checks; the depth CLI help pin moved to `tools/tests/test_depth_cli_help.py`. `docs/PROTOCOL_MATRIX.md` holds a table generated from the stream built-ins (`Registry::transports`), `ProtocolId::ALL`, `Protocol::ALL`, `depth::decoders()` (the depth dispatch is now that table) and `continuation::PROTOCOLS` by `crates/product/tests/it/protocol_matrix.rs` (the test fails on drift; `UPDATE_PROTOCOL_MATRIX=1` rewrites it; exhaustive-match tests catch a variant missing from either `ALL`). After review the docs gate also resolves reference links and `#heading` fragments, skips inline code, matches fences by delimiter, and asks git about every hex token; FFI repeats `unreachable_pub` in its own lint table. `docs/API.md:1-191` became a library map; `DEPTH_CONTRACT.md`, `PROTOCOLS.md`, `DNP3_WORKFLOWS.md` and the BGP leaves lost their receipts, base pins and worker notes, and their `product::deep::bgp_*` paths now name `pcap_evidence_bgp` modules (the Rust snippets in BGP_STATE/IMPORT/ASSOCIATION were compiled once as a throwaway example; they are not gated). `ENGINEERING.md` was already archived and its policy is ADRs 0001-0003; per-crate READMEs exist. `AGENTS.md` points at `ARCHITECTURE.md`, `docs/STATUS.md` and this archived plan. **Declined:** moving the leaves into `docs/contracts/`, `docs/bgp/` and `docs/formats/` — it would churn every cross-link for no reader benefit now that links are gated. **Since done:** the process-sense "slice" wording is gone (`NEXT_PARSER_SLICE.md` is `MODBUS_TCP.md`). External source pins in `SOURCES.md` are kept on purpose. |

## 5. Owner decisions (answered 2026-12-03)

| # | Decision | Answer |
| --- | --- | --- |
| D1 | PR #5 | Merged as the baseline (`350de98`). |
| D2 | Disk | `target/` deleted. The project ceiling is raised to 200 GB. `.git/pr5/` and `.local-build/` stay. |
| D3 | Format and schema bumps | Allowed. Nothing outside this repository depends on the formats; the project is in development. |
| D4 | BGP | In-repo crate. |
| D5 | Removal candidates | Keep `bgp_replay` as `bgp::analysis::replay`. Delete `tools/product/history.py` with its test and `docs/product/HISTORY.md`. Keep `tools/pcap-parser-oracle` and `product/live/capture_linux.c`. |
| D6 | Network fetches | `libfuzzer-sys` and a Python formatter/linter may be fetched. |
| D7 | History checkpoints | Delete the inert records. |

## 6. What the audit did and did not check

- Nine parallel read-only audits covered: the root crate; streaming against
  root; history and history-app; product without BGP; BGP decode and state;
  BGP storage and import; scripts, tools, desktop and CI; documentation and
  the PR #5 review log; tests and fixtures.
- Spot-checked directly after the audits: the `observer.is_none()` branches
  and test counter in `src/fragment.rs`; the history → streaming and product →
  streaming imports; `src/json.rs` being encode-only; the 16
  `from_normalized` call sites; 38 product integration-test files;
  `static_check.py` globbing; the PR #5 local/remote divergence with identical
  trees; zero traits in the BGP files; the seven store magics; the
  `hard_link` publish sites; the `evidence_tool.py` import failure; `target/`
  sizes.
- Not done: no build, test, Clippy or fuzz run. The baseline state of the
  gates on this tree is unknown until P0.3. Function lengths and import graphs
  come from scripts over the source text and are approximate.
- Read only in part: `src/semantics/dnp3.rs`, `src/capture.rs`, most BGP files
  (outlines, selected ranges and grep), most test bodies, most `BGP_*.md`
  documents, schema bodies, `evidence/*.json` contents.
- Not verified: whether the two engines agree on any fixture today (P2.5
  finds out); whether helper copies in tests are semantically equivalent;
  whether the BGP SAFI "supported" predicates differ on purpose
  (`bgp_state.rs:78` vs `bgp_association.rs:1824`); whether sealed stores
  exist outside this repository; the disk and time savings expected from P1
  (measure at the P1 exit).
