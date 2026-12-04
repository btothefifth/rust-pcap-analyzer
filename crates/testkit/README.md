# pcap-evidence-testkit

Test builders and typed assertions for the workspace's tests: classic PCAP and
PCAPNG files, Ethernet/VLAN/IP/TCP/UDP packets, a tiny fixed TCP flow, DNP3,
Modbus, BGP, MRT and BMP builders, strict JSON reading with path lookups and
scratch directories. A dev-dependency only, with no dependencies of its own; it
uses no production encoder or decoder, so the bytes it builds are an
independent witness for the code under test.
