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
