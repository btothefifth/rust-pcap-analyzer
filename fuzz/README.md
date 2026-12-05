# Coverage-guided fuzzing

One crate holds every cargo-fuzz/libFuzzer target (18). It is excluded from the
workspace because `libfuzzer-sys` (pinned to 0.4.10, graph pinned by
`fuzz/Cargo.lock`) is the only external dependency in the repository.

| Target | Exercises |
|---|---|
| `capture`, `capture_parity` | PCAP/PCAPNG container parsing, slice and reader paths |
| `wire`, `tcp`, `provenance`, `index` | link/network decoding, TCP reassembly, spans, sidecar index |
| `engine`, `protocols`, `semantics` | snapshot analysis, protocol probes, DNP3/Modbus semantics |
| `streaming`, `stream_protocols`, `network` | streaming runner, its protocol plugins and layer walk |
| `state_transitions` | history tuple state machine |
| `research` | product protocol decoders |
| `bgp_wire`, `bgp_mrt`, `bgp_bmp` | BGP message decoding, MRT and BMP containers (determinism checked) |
| `bgp_store` | sealed BGP store readers (captured journal, MRT and BMP blobs) |

## Corpus and replay

`corpus.tar.gz` holds one minimized corpus per target (10,882 inputs, about
5 MB unpacked), the libFuzzer `-merge=1` reduction of a one-hour campaign. The
`fuzz-replay` gate step builds every target without coverage instrumentation,
with debug assertions and overflow checks, and runs each input once
(`scripts/fuzz_corpus.py replay`). The build needs the dependency in the local
Cargo cache (`cargo fetch --manifest-path fuzz/Cargo.toml --locked`, once,
online).

## Running a campaign

With cargo-fuzz and a nightly toolchain installed, unpack the corpus and fuzz
one target:

```sh
python3 -m scripts.fuzz_corpus unpack fuzz/corpus
cargo +nightly fuzz run capture -- -max_total_time=300 -rss_limit_mb=2048
```

To keep what a campaign found, merge it into a fresh directory per target and
repack (`python3 -m scripts.fuzz_corpus pack DIR`), checking the size first.
Use only synthetic or explicitly authorized sanitized corpus bytes. Reproduce
a crash as an ordinary deterministic Rust test at the earliest owning
boundary.

## Campaigns run

One campaign ran all 18 targets for one hour each, in parallel, with
libFuzzer, AddressSanitizer, debug assertions and overflow checks, seeded from
`scripts/build_hardening_corpus.py` and the repository's small capture
fixtures. It executed 1.02 billion inputs (from 0.78 million for `semantics`
to 444 million for `wire`) and left no crash, timeout or leak artifact.
Final libFuzzer edge coverage per target:

| Target | Edges | Target | Edges | Target | Edges |
|---|---|---|---|---|---|
| `engine` | 8,075 | `streaming` | 6,515 | `bgp_wire` | 3,904 |
| `research` | 2,498 | `protocols` | 1,803 | `bgp_bmp` | 1,448 |
| `bgp_mrt` | 1,385 | `semantics` | 1,299 | `network` | 1,102 |
| `stream_protocols` | 1,092 | `state_transitions` | 862 | `tcp` | 860 |
| `bgp_store` | 669 | `capture_parity` | 650 | `wire` | 587 |
| `capture` | 576 | `index` | 400 | `provenance` | 125 |

These are instrumented edges reached, not line coverage; source-level
coverage was not measured. `provenance` and `index` gained little over their
seeds, so their harnesses reach a small part of the code.
