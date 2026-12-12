# Sources and version boundaries

The references consulted for format and protocol work. URLs point to external
primary sources; no specification text, third-party implementation or
third-party capture is vendored, and none is a runtime dependency or a
correctness oracle. Internet-Drafts are work in progress, not final RFCs.
Protocol depth is set by the implementation and its emitted
unsupported/incomplete states, not by this list. BGP references are cited in
the [BGP contracts](product/BGP_COMPLETION.md).

## Capture formats and transport

| Subject | Reference | Use and boundary |
|---|---|---|
| Classic PCAP | https://www.ietf.org/archive/id/draft-ietf-opsawg-pcap-08.html, https://www.tcpdump.org/manpages/pcap-savefile.5.html | Header and record structure, units, link-field semantics |
| PCAPNG | https://www.ietf.org/archive/id/draft-ietf-opsawg-pcapng-05.html, https://github.com/pcapng/pcapng | Sections, interfaces, block bounds, option layout and timestamps |
| TCP | https://www.rfc-editor.org/rfc/rfc9293 | Sequence space and transport concepts; no full endpoint state-machine emulation |
| IPv6 and fragmentation | https://www.rfc-editor.org/rfc/rfc8200 | Extension headers and fragment reassembly |
| GRE, VXLAN, Geneve | https://www.rfc-editor.org/rfc/rfc2784, https://www.rfc-editor.org/rfc/rfc2890, https://www.rfc-editor.org/rfc/rfc7348, https://www.rfc-editor.org/rfc/rfc8926 | Tunnel headers |
| Radiotap | https://www.radiotap.org/ | Documented common data paths only |
| Capture offload | https://wiki.wireshark.org/CaptureSetup/Offloading | Why a checksum observation is not an on-wire-invalid assertion |
| Independent PCAP parser | https://github.com/rusticata/pcap-parser | The optional oracle in `tools/pcap-parser-oracle` pins 0.17.0 |
| libFuzzer harness | https://docs.rs/libfuzzer-sys/0.4.10/libfuzzer_sys/ | The fuzz workspace pins 0.4.10 |

## Application protocols

| Subject | Reference | Use and boundary |
|---|---|---|
| DNS | https://www.rfc-editor.org/rfc/rfc1035 | Message metadata |
| HTTP/1.1 | https://www.rfc-editor.org/rfc/rfc9112 | Message framing |
| TLS | https://www.rfc-editor.org/rfc/rfc8446 | ClientHello metadata; no decryption |
| QUIC | https://www.rfc-editor.org/rfc/rfc9000 | Long invariant headers only |
| DHCPv4, DHCPv6 | https://www.rfc-editor.org/rfc/rfc2131, https://www.rfc-editor.org/rfc/rfc8415 | Message metadata; the upstream Wireshark `dhcp.pcap` fixture is pinned by hash in `corpus/manifest.json` and not redistributed |
| SCTP | https://www.rfc-editor.org/rfc/rfc9260 | No association or stream reassembly |
| SMB2 | https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/ | Direct TCP, compound headers, NEGOTIATE metadata and opaque transforms |

The per-family specification URLs of the product decoders are in
`crates/product/research/catalog.json`.

## Modbus

The normative source is the MODBUS Application Protocol Specification V1.1b3
(<https://www.modbus.org/file/secure/modbusprotocolspecification.pdf>; index
<https://www.modbus.org/modbus-specifications>), with framing references at
<https://www.modbus.org/specs.php>. Sections 6.1 and 6.2 define read-coil and
discrete-input packing and the zero-fill of unused high-order response bits;
sections 6.3–6.6 the register and single-coil fields; sections 6.11 and 6.12
the write-multiple shapes, limits, bit order and register byte order. The FC15
and FC16 payload cases use the specification's worked values; their MBAP
wrappers and captures are original. FC15's unused request-bit wording is a
recommendation and is not treated as a MUST. Register maps and vendor semantics
are not inferred.

## DNP3

DNP3 is governed by IEEE 1815; this repository holds no licensed normative
edition and claims no IEEE conformance. Qualifier values and group/variation
descriptions were cross-checked against Step Function I/O's DNP3 API reference
(<https://docs.stepfunc.io/dnp3/1.6.0/rust/dnp3/app/enum.QualifierCode.html>,
<https://docs.stepfunc.io/dnp3/1.6.0/rust/dnp3/app/enum.Variation.html>,
<https://docs.stepfunc.io/dnp3/0.9.0/java/io/stepfunc/dnp3/FunctionCode.html>).
The required-object, defined-function and layout guards follow DNP Users Group
AN2013-004b, *Validation of Incoming DNP3 Data*, tables 2 and 3
(<https://www.dnp.org/Portals/0/Public%20Documents/DNP3%20AN2013-004b%20Validation%20of%20Incoming%20DNP3%20Data.pdf>).
Link-control bit masks and names were compared with Wireshark's
`packet-dnp.c` (<https://github.com/wireshark/wireshark/blob/master/epan/dissectors/packet-dnp.c>)
and the passive framing context with <https://www.snort.org/document/readme-dnp3>.
The CRC check `123456789 -> EA82` is an independent known answer
(<https://docs.rs/crc16/latest/crc16/>). The integer, bit-packing and float
fixtures are project assertions that still need independent normative review.

Historical bug reports in other tools motivated the timestamp, reassembly,
metadata-preservation and malformed-input regression families; that does not
claim those bugs persist elsewhere.
