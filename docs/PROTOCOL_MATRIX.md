# Protocol matrix

The registry inventory is generated from the stream
engine's built-in plugins, `pcap_evidence_protocols::ProtocolId`, the product
registry's `Protocol`, the depth decoders (`depth::decoders()`) and the history
continuation framers (`depth::continuation::PROTOCOLS`).
`crates/product/tests/it/protocol_matrix.rs` fails when this table and the
registries disagree, and rewrites it with `UPDATE_PROTOCOL_MATRIX=1`.

- *Decoded by*: `snapshot` and `stream` are the two capture engines (DNP3 and
  Modbus/TCP have semantics and transactions in both); `product` protocols are
  framed by `pcap-product`; `depth` and `history` rows have no capture-engine
  decoder. Depth can also try Zigbee automatically on supported IEEE 802.15.4
  links. The product event there describes the MAC frame.
- Transport observations such as ICMPv6 Neighbor Discovery do not require
  a registered application framer and are outside the table.
- *Transport*: what the stream engine or product framer reads. `link` is a
  link-layer frame; a `framed unit` is a protocol unit the caller supplies to
  `pcap-depth decode`.
- *Depth decoder*: the protocol hypotheses `pcap-depth decode` accepts for the
  protocol.
- *History continuation*: `pcap-evidence-history-app` continues the protocol's
  framer across a stored TCP range.
- *Cargo feature* is the `pcap-evidence-product` feature that compiles the
  framer; all are on by default. `always` means no feature gates it.

<!-- BEGIN GENERATED: protocol matrix -->

| Protocol | Decoded by | Transport | Depth decoder | History continuation | Cargo feature |
| --- | --- | --- | --- | --- | --- |
| `dnp3` | snapshot, stream | tcp, udp | `dnp3.objects` | yes | always |
| `modbus` | snapshot, stream | tcp | `modbus.registers`, `modbus.modelled` | yes | always |
| `iec104` | snapshot, stream | tcp | `iec104` | yes | always |
| `dns` | stream | tcp, udp | no | no | always |
| `http1` | stream | tcp | no | no | always |
| `tls` | stream | tcp | no | no | always |
| `quic` | stream | udp | no | no | always |
| `dhcp` | stream | udp | no | no | always |
| `dhcpv6` | stream | udp | no | no | always |
| `smb2` | stream | tcp | no | no | always |
| `ntp` | stream | udp | no | no | always |
| `netflow9` | product | udp | no | no | `standard` |
| `ipfix` | product | udp | no | no | `standard` |
| `bgp` | product | tcp | no | no | `extensions` |
| `snmp` | product | udp | no | no | `extensions` |
| `mqtt` | product | tcp | no | no | `extensions` |
| `ftp` | product | tcp | no | no | `extensions` |
| `tftp` | product | udp | no | no | `extensions` |
| `pop3` | product | tcp | no | no | `extensions` |
| `imap` | product | tcp | no | no | `extensions` |
| `telnet` | product | tcp | no | no | `extensions` |
| `sip` | product | tcp, udp | no | no | `extensions` |
| `rtp` | product | udp | no | no | `extensions` |
| `pptp` | product | tcp | no | no | `extensions` |
| `bacnet_ip` | product | udp | `bacnet_ip` | no | `industrial` |
| `bacnet_mstp` | product | link | `bacnet_mstp` | no | `industrial` |
| `enip_cip` | product | tcp, udp | `enip_cip` | yes | `industrial` |
| `goose` | product | link | `goose` | no | `industrial` |
| `sampled_values` | product | link | `sampled_values` | no | `industrial` |
| `mms` | product | tcp | `mms` | no | `industrial` |
| `s7` | product | tcp | `s7` | yes | `industrial-full` |
| `hart_ip` | product | tcp | no | no | `industrial-full` |
| `fins_udp` | product | udp | no | no | `industrial-full` |
| `fins_tcp` | product | tcp | no | no | `industrial-full` |
| `ads` | product | tcp | no | no | `industrial-full` |
| `opcua_tcp` | product | tcp | `opcua_tcp` | yes | `industrial-full` |
| `melsec_3e` | product | tcp | no | no | `industrial-full` |
| `c37118` | product | tcp, udp | no | no | `industrial-full` |
| `ethercat` | product | link | `ethercat` | no | `industrial-full` |
| `profinet_rt` | product | link | `profinet_rt` | no | `industrial-full` |
| `powerlink` | product | link | `powerlink` | no | `industrial-full` |
| `stp` | product | link | `stp` | no | `standard` |
| `lldp` | product | link | no | no | `standard` |
| `ieee802154` | product | link | `ieee802154` | no | `standard` |
| `ptp` | product | udp, link | no | no | `standard` |
| `socketcan` | product | link | no | no | `standard` |
| `smtp` | product | tcp | no | no | `extensions` |
| `iso_cotp` | depth, history | tcp | `iso_cotp` | yes | always |
| `zigbee` | depth | framed unit | `zigbee` | no | always |

<!-- END GENERATED: protocol matrix -->

What each framer decodes, and where it stops, is in
[product/PROTOCOLS.md](product/PROTOCOLS.md); the deeper opt-in subset and its
history semantics are in [product/DEPTH_CONTRACT.md](product/DEPTH_CONTRACT.md).
The [Modbus/TCP profile](product/MODBUS_TCP.md) lists supported
functions, fields and transaction scope.
