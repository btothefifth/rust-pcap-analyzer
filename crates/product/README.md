# pcap-evidence-product

Adds protocol decoders beyond the snapshot crate, NDJSON and TLV outputs, and
the BGP capture, MRT and BMP tooling. Binaries: `pcap-product` and
`pcap-depth`.

- Protocol depth: [`docs/product/PROTOCOLS.md`](../../docs/product/PROTOCOLS.md)
- BGP: [`docs/product/BGP_COMPLETION.md`](../../docs/product/BGP_COMPLETION.md)
- Desktop interface: [`docs/product/GUI.md`](../../docs/product/GUI.md)
- Research tooling: [`docs/product/RESEARCH.md`](../../docs/product/RESEARCH.md)
- What works and what does not: [`docs/STATUS.md`](../../docs/STATUS.md)

```sh
cargo build --release --locked --offline -p pcap-evidence-product
target/release/pcap-product analyze sample.pcap --profile ics-full -o new.events.ndjson
```

## Profiles

`--profile` adds framing groups on top of the built-in streaming analyzers. A
profile is not an allowlist: it never turns off an engine protocol.

| Profile | Additional framing groups |
|---|---|
| it-light | standard |
| it-full | standard, extensions |
| ics-core | standard, industrial |
| ics-full (default) | standard, extensions, industrial, industrial-full |

Supplemental link decoders follow the compiled features, not the profile.
`registry` lists the additional decoders, not every engine capability. Feature
gates control registration; they do not remove all parser code from a
no-default-features build.

## Ports

`--dnp3-port`, `--modbus-port` and `--iec104-port` take comma lists and may
repeat. The first occurrence replaces the protocol's default ports, later ones
add distinct values, and each list holds at most 128 ports. Ports are used only
as hints, only with `--allow-port-hints`, and only when no content detector
matched; a content match is never discarded in favour of a port.

## Evidence boundaries

Each additional decoder reports the consumed frame extent, named metadata,
field-relative source ranges, issues, its version and `metadata-only`
support; none implies complete device semantics. Conflicting detector matches
stay ambiguous. The sink receives each packet's captured bytes with the packet
event (`EventSink::emit_packet`) and decodes supplemental link evidence from
those bytes, so it never reads the capture again. The new decoders do not
correlate requests and responses, and a decoder failure is reported rather than
bridged. In-process Rust plugins are trusted code, not sandboxed.
