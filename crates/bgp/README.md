# pcap-evidence-bgp

BGP route evidence above the framing layer: wire decoding, the offline session
observer and Adj-RIB-In candidate reduction, MRT and BMP import, the sealed
source stores, persisted queries and offline analyses, the renderers and the
claims tables (`render::claims`).

Everything here interprets supplied evidence; nothing claims a route was
installed, selected or propagated by a real speaker. Depends on
`pcap-evidence-core` only. The `pcap-depth bgp …` commands in
`pcap-evidence-product` are its command-line front end.
