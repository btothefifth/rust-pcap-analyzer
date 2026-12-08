# Independent `pcap-parser` oracle

This optional binary uses `pcap-parser = 0.17.0` and **does not depend on the root
parser**. It emits packet ordinals and captured/original lengths for classic PCAP,
PCAPNG Enhanced Packet Blocks and Simple Packet Blocks. It does not normalize raw
clocks or decode protocols. Other PCAPNG blocks are not claimed equivalent; a
count mismatch on an unsupported old packet-block variant must be adjudicated.

It is outside the Cargo workspace and needs the `pcap-parser` crate, which the
workspace does not vendor; its `Cargo.lock` pins the versions. Build it only
when that dependency is available:

```sh
cargo build --manifest-path tools/pcap-parser-oracle/Cargo.toml --locked --release
python tools/evidence_tool.py differential capture.pcap receipts/differential-01 \
  --binary target/release/pcap-stream \
  --pcap-parser tools/pcap-parser-oracle/target/release/pcap-parser-independent-oracle \
  --require pcap-stream,tshark,pcap-parser
```

Upstream API reference: https://github.com/rusticata/pcap-parser/blob/master/src/traits.rs
