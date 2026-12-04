# pcap-evidence (snapshot engine)

The snapshot engine reads a whole capture, reconstructs its flows through the
core pipeline, decodes applications through the protocol registry and writes
one analysis report (`engine::analyze`, `report`). `correlate` adapts the
shared transaction and DNP3 confirmation correlators; its public helpers take
the stream-boundary evidence explicitly (`BoundaryEvidence`). The
`pcap-evidence` binary inspects and analyses captures.

An analysis is evidence, not an intrusion verdict. Depends on core and
protocols.
