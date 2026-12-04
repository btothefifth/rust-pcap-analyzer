# pcap-evidence-protocols

Every protocol dissector, one module per family (DNP3, Modbus, IEC 104,
ISO/S7, OPC UA, CIP, BACnet, fieldbus, STP, IEC 61850, Zigbee and the IT
protocols). Each exposes the parts of the model in `api`: an advisory probe, a
framer from stream bytes to units, a decoder, and where it has them a session,
a correlator and a projection. `ProtocolId` names the protocols and
`registry::Registry` holds a driver's entries. `transaction` is the one
request/response correlator both engines use; `dnp3::confirm` correlates DNP3
confirmations.

Decoded results that carry a validated claim are opaque. Depends on
`pcap-evidence-core` only.
