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

`python3 scripts/check.py fuzz-build` type-checks every target with
`--cfg fuzzing`; it needs the dependency in the local Cargo cache
(`cargo fetch --manifest-path fuzz/Cargo.toml --locked`, once, online).

With cargo-fuzz and a nightly toolchain installed:

```sh
cargo +nightly fuzz run capture -- -max_total_time=300 -rss_limit_mb=2048
```

Use only synthetic or explicitly authorized sanitized corpus bytes. Reproduce
a crash as an ordinary deterministic Rust test at the earliest owning
boundary. The build gate is not a fuzz campaign; no sustained campaign has
been run.
