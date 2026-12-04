# Protocol matrix

Every protocol the analyzers name, generated from the protocol enums
(`pcap_evidence_protocols::ProtocolId` and the product registry's `Protocol`).
`crates/product/tests/it/protocol_matrix.rs` fails when this table and the enums
disagree, and rewrites it with `UPDATE_PROTOCOL_MATRIX=1`.

- *Decoded by*: DNP3 and Modbus/TCP have semantics and transactions in the
  snapshot and stream engines (the snapshot also decodes DNP3 in UDP
  datagrams); the product protocols are framed by `pcap-product` and
  `pcap-depth`.
- *History continuation*: `pcap-evidence-history-app` continues the protocol's
  framer across a stored TCP range (`depth::continuation::PROTOCOLS`).
- *Cargo feature* is the `pcap-evidence-product` feature that compiles the
  framer; all are on by default.

<!-- BEGIN GENERATED: protocol matrix -->

| Protocol | Decoded by | Transport | History continuation | Cargo feature |
| --- | --- | --- | --- | --- |
| `dnp3` | snapshot, stream | tcp | yes | always |
| `modbus` | snapshot, stream | tcp | yes | always |
| `netflow9` | product | udp | no | `standard` |
| `bgp` | product | tcp | no | `extensions` |
| `snmp` | product | udp | no | `extensions` |
| `ftp` | product | tcp | no | `extensions` |
| `tftp` | product | udp | no | `extensions` |
| `pop3` | product | tcp | no | `extensions` |
| `imap` | product | tcp | no | `extensions` |
| `telnet` | product | tcp | no | `extensions` |
| `sip` | product | tcp | no | `extensions` |
| `rtp` | product | udp | no | `extensions` |
| `pptp` | product | tcp | no | `extensions` |
| `bacnet_ip` | product | udp | no | `industrial` |
| `bacnet_mstp` | product | link | no | `industrial` |
| `enip_cip` | product | tcp | yes | `industrial` |
| `goose` | product | link | no | `industrial` |
| `sampled_values` | product | link | no | `industrial` |
| `mms` | product | tcp | no | `industrial` |
| `iec104` | product | tcp | yes | `industrial-full` |
| `s7` | product | tcp | yes | `industrial-full` |
| `hart_ip` | product | tcp | no | `industrial-full` |
| `fins_udp` | product | udp | no | `industrial-full` |
| `fins_tcp` | product | tcp | no | `industrial-full` |
| `ads` | product | tcp | no | `industrial-full` |
| `opcua_tcp` | product | tcp | yes | `industrial-full` |
| `melsec_3e` | product | tcp | no | `industrial-full` |
| `c37118` | product | tcp | no | `industrial-full` |
| `ethercat` | product | link | no | `industrial-full` |
| `profinet_rt` | product | link | no | `industrial-full` |
| `powerlink` | product | link | no | `industrial-full` |
| `stp` | product | link | no | `standard` |
| `iso_cotp` | history only | tcp | yes | always |

<!-- END GENERATED: protocol matrix -->

What each framer decodes, and where it stops, is in
[product/PROTOCOLS.md](product/PROTOCOLS.md); the deeper opt-in subset and its
history semantics are in [product/DEPTH_CONTRACT.md](product/DEPTH_CONTRACT.md).
The [Modbus/TCP profile](product/NEXT_PARSER_SLICE.md) lists supported
functions, fields and transaction scope.
