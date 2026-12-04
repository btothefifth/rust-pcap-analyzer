# pcap-evidence-core

The dependency-free kernel of the workspace: errors and limits, exact capture
time, SHA-256, the output-only JSON encoder, provenance (`PacketId`,
`EvidenceBytes`, spans), PCAP and PCAPNG readers and writer, the link, tunnel
and IP layers, IP fragment and TCP reassembly with loss attribution, the one
transport pipeline (`pipeline`: a driver supplies a `PacketObserver` and an
`EvictionPolicy`), the binary codec, sealed-blob framing, no-clobber
publication and the command-line argument cursor.

It depends on `std` only and never on another workspace crate. See
[ARCHITECTURE.md](../../ARCHITECTURE.md) for its place in the graph.
