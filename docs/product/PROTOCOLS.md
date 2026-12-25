# Additional protocol framing matrix

BGP scope, evidence links and qualification state are in the
[BGP support matrix](BGP_COMPLETION.md#support-matrix) of the
[BGP completion contract](BGP_COMPLETION.md); the BGP library modules are listed
in [API.md](../API.md#bgp-modules).

## BGP candidate route state

`pcap_evidence_bgp::rib::candidate_state`, specified in
[BGP_STATE.md](BGP_STATE.md), consumes normalized captured and imported
observations with their inherited provenance, keeps sources, sessions,
generations and directions apart, reports replay and withdrawal outcomes and
conflicting alternatives, and quarantines identities it cannot verify. Candidate
state is not an endpoint RIB, a best path, causal proof or an authoritative
source, and it joins nothing across sources. Producer budget parity, broader
capability and session semantics, live, scale, fuzz and normative qualification
remain open.

## DNP3 fragment and streaming confirmation candidates

The snapshot path provides `correlate::dnp3_confirmation_candidates`, a
CRC-checked fragment witness verifier, and the analysis fields
`dnp3_confirmation_candidates` and `dnp3_confirmation_error`. The streaming path
adds a `dnp3.confirmation_candidate` event for verified TCP fragments, bounded by
capture, session, window, generation and exact participant evidence. Neither
replaces or changes `transaction_candidates`; see
[DNP3_WORKFLOWS.md](../DNP3_WORKFLOWS.md) for behavior and limits.

One verified CONFIRM and one eligible response fragment in a flow can produce
`candidate_confirmation` only with reversed individual addresses, opposite
captured directions and link DIR, equal fragment sequence and UNS namespace,
CONFIRM CON=0 and response CON=1. Reuse, duplicate confirmations/targets, colliding
header alternatives and unverifiable fragments never select a winner. A
transport-complete fragment need not belong to a complete application message;
this does not decode or complete its object body. Header bytes, source spans,
link CRC dependencies and all packet witnesses remain explicit.

The streaming projection is TCP-only and does not pair separate UDP datagrams.
Secure authentication, endpoint acceptance and effects, causality,
endpoint-authoritative cross-APDU file transfer, Group 70 authentication and
secure file semantics, live, scale, fuzz, external-corpus and normative
qualification are not claimed.

The table lists implemented wire subsets. [Service fields](SERVICE_FIELDS.md)
defines versioned framing output and the distinction between metadata and
partial service decoding. The readers live in `crates/protocols/src/` and
the product dispatchers in `crates/product/src/`. The [depth observer](DEPTH_CONTRACT.md)
is opt-in. Recognition can remain ambiguous.

The inherited engine provides [Modbus/TCP](MODBUS_TCP.md), DNP3,
[DNS](../streaming/DNS.md), [HTTP/1](../streaming/HTTP.md),
[TLS](../streaming/TLS.md), [SMB2](../streaming/SMB2.md), and [NTP, DHCP and QUIC](../streaming/NETWORK_SERVICES.md).

The current DNP3 semantic subset covers CRC-validated framing, transport and
application evidence plus direction/PRM/FCB/FCV/DFC link-control fields,
broadcast evidence, named function codes, indexed read selectors,
one/two/four-byte ranges, standard non-secure binary, counter, analog, deadband,
time, packed-status, variable-octet, and control-relay object layouts across
the supported qualifier forms. Group 0 also has a bounded attribute envelope
projection: typed unsigned/signed integer, float-bit-pattern, time, known boolean,
and hash-only string/octet/bit values, plus even-width attribute-list entries;
Group 0 variation 254 read requests remain header-only evidence. Root Group 70
free-format qualifier 0x5B variations 3--8 additionally expose exact
length-prefixed file-object spans, bounded command/status, transport and
descriptor metadata, and hash-only filename/file-specification/authentication-key/
content fields. Reserved secondary
link-control bits and unknown
link functions remain retained frames with explicit diagnostics rather than
being treated as valid semantics. Complete assembled messages receive a second
source-bound semantic report, so an object split across application fragments
can be decoded when the verified bytes are contiguous. The opt-in product depth
sink also correlates complete assembled Group 70 observations into bounded
file-transfer candidates keyed by capture session, endpoint pair, and file
handle, retaining block hashes, gaps, duplicates, conflicts, and witnesses.
It remains intentionally bounded: secure authentication, Group 70 authentication
variation 2, endpoint-authoritative transfer processing, complete endpoint state,
and normative all-variation conformance are not claimed.

| Identifier | Entry surface | Implemented subset | Explicit boundary |
|---|---|---|---|
| [socketcan](SERIAL_FIELDS.md#socketcan) | LINKTYPE 227 | Classic CAN and CAN FD identifier, flags, lengths and optional DLC | No CAN XL or signal decoding |
| [ptp](TIMING_FIELDS.md) | UDP, EtherType 0x88f7 | Eight PTP v2 timing message layouts and bounded TLV headers | Zero SDO identifier, no clock selection or synchronization claims |
| [netflow9, ipfix](FLOW_FIELDS.md) | UDP | Data and Options Templates, typed records and ranges | Templates local to one datagram |
| bgp | TCP | Common <=4096-byte message envelopes plus opt-in bounded route-evidence normalization for complete OPEN/UPDATE/KEEPALIVE/NOTIFICATION/ROUTE-REFRESH messages, supported prefixes, withdrawals, and path-attribute ranges | No extended-message negotiation, RIB/best-path state, endpoint effect, timing causality, or full path-attribute/conformance semantics |
| [snmp](SNMP_FIELDS.md) | UDP | Versions 1, 2c and 3, PDUs, OIDs and variable bindings | Encrypted data opaque, no MIB inference |
| [mqtt](MQTT_LLDP.md) | TCP | CONNECT, PUBLISH, control types and subscription filters | Cleartext, no broker state |
| [smtp](SMTP.md) | TCP | SYN-anchored HELO, EHLO, opening and reply fields | No message, address or authentication fields |
| ftp | TCP | Bounded command/status line metadata | No credentials, transferred file reconstruction or full multiline state |
| [tftp](TFTP.md) | UDP | Requests, data, acknowledgements, errors and size, timeout and window options | No negotiated transfer/session reconstruction |
| pop3 | TCP | Command and status line metadata | No authentication/body export or multiline download state |
| imap | TCP | Tagged/untagged line metadata | No literal body or complete IMAP state machine |
| [telnet](TIMING_FIELDS.md) | TCP | IAC commands, option envelope and NAWS dimensions | No NVT terminal/session simulation or plaintext export |
| [sip](SIP.md) | TCP, UDP | Start line, CSeq, Call-ID digest, Via transport, body length | No folded headers, dialog, media or authorization interpretation |
| [rtp](RTP_FIELDS.md) | UDP | RTP v2 header, extensions and compound RTCP reports | Structural candidate only, no media content |
| [pptp](TIMING_FIELDS.md) | TCP | Control header, length, cookie, message type and Echo fields | Not every message body or GRE/PPP connection state |
| [bacnet_ip](BACNET_FIELDS.md) | UDP | Discovery, property services and bounded tag values | Partial services and segmentation |
| [bacnet_mstp](SERIAL_FIELDS.md) | Link type 165 | Legacy CRCs, routing, discovery and property services | No extended frames or cross-frame pairing |
| [ieee802154](SERIAL_FIELDS.md) | Link types 195 and 230 | Classic MAC control, addresses, PAN and optional FCS | No radio input or protected payload interpretation |
| [enip_cip](CIP_FIELDS.md) | TCP, UDP discovery | Encapsulation, CPF, selected services, paths and nested messages | Connected payloads require a binding |
| [goose](IEC61850_FIELDS.md) | EtherType 0x88b8 | Control metadata, counters, time and bounded data summaries | Not full IEC 61850 data models or endpoint behavior |
| [sampled_values](IEC61850_FIELDS.md) | EtherType 0x88ba | ASDU timing, sample counters and synchronization metadata | Not every ASDU value/time/quality semantics |
| [mms](ISO_FIELDS.md) | TCP, direct BER or single presentation value in TPKT | Confirmed Read and Write variables, data, results and invoke IDs | No association state or device effects |
| iec104 | TCP (core: snapshot, stream, depth, history) | Full I/S/U APCI, 59 ASDU types with quality/CP24/CP56 semantic subset, U-frame and command activation/deactivation correlation ([repeated ones by order](../streaming/CONTRACT.md#transactions), because they carry no identifier), stateful APCI depth session | Wire observations only; no controlled-station execution proof or TLS |
| [s7](S7_FIELDS.md) | TCP | [COTP controls](ISO_FIELDS.md), setup and variable operations with item ranges | History continues segmented data |
| [hart_ip](INDUSTRIAL_FIELDS.md) | TCP | Session and selected token messages | Partial command and response coverage |
| [fins_udp](INDUSTRIAL_FIELDS.md) | UDP | Routing and memory operations | No device memory model |
| [fins_tcp](INDUSTRIAL_FIELDS.md) | TCP | Envelope and embedded memory operations | No session simulation |
| [ads](INDUSTRIAL_FIELDS.md) | TCP | Commands 1–9, statuses and lengths | No symbol table |
| [opcua_tcp](OPCUA_FIELDS.md) | TCP | Transport, channel and selected unsecured services at depth | Explicit context required for services |
| [melsec_3e](INDUSTRIAL_FIELDS.md) | TCP | Binary 3E batch and random access | No ASCII or 4E |
| [c37118](INDUSTRIAL_FIELDS.md) | TCP, UDP | Synchrophasor time quality, CRC, commands, header digests and CFG-1/2 device layouts | Measurement scaling and CFG-3 content remain open |
| [ethercat](FIELDBUS_FIELDS.md) | EtherType 0x88a4 | Ordered commands, addressing, flags, IRQ and working counters | No process image or device state |
| [profinet_rt](FIELDBUS_FIELDS.md) | EtherType 0x8892 | Cyclic status, DCP discovery, selectors, parameters and control responses | No complete IRT, configuration or device model |
| powerlink | EtherType 0x88ab | [SoC, PReq/PRes, SoA and ASnd control fields](FIELDBUS_FIELDS.md#powerlink) | PDO mapping, service payloads and clock synchronization unknown |
| [lldp](MQTT_LLDP.md) | EtherType 0x88cc | Mandatory TLVs, names, capabilities and management addresses | No topology inference |
| stp | 802.3 LLC | [Config, TCN, RSTP and MSTP with CIST and ordered MSTIs](FIELDBUS_FIELDS.md#spanning-tree) | No bridge topology or state simulation |

## Choosing a product registry

Rust callers can use `pcap_evidence_product::registry::stream_config()`
to start with the same detector capacity as the product and depth CLIs.
It reserves capacity for up to 64 detectors. The stream-only default of 16
is too small for `ics-core` with all default features and UDP timing enabled.
The registry rejects a caller limit below the selected profile's size.
Adding a reader changes the plugin list and the detection observations,
including nonmatches, so even unchanged captures can have new chain hashes.

## Specification references and test scope

See `crates/product/research/catalog.json` for per-family primary specification URLs,
clause references where recorded, independently built fixtures, exact source hashes,
assertions and the normative-review status. A pending standard edition review must
not be converted to reviewed merely because a URL or an upstream implementation
exists. Protocol-specific external semantic adapters and native execution are not
complete for every family. The [framing inventory](../../crates/product/tests/fixtures/inventory.json)
lists the direct stream and datagram fixtures. Link and inherited cases
live in the research catalog.

Field ranges refer to the current reconstructed message. Some metadata, such as
counts or derived lengths, is computed from a range rather than a literal single
wire field. Compose message-relative ranges with evidence source spans before
claiming exact packet offsets. Raw state-machine snapshots and fully transitive
provenance for every derived field remain deeper research instrumentation work.

Unknown or unsupported variants return typed failure or remain opaque; no
insecure or convenient bytes are invented to make a message parse. The opt-in
depth observer now provides a bounded IEEE 802.15.4/Zigbee subset, but security
payloads remain opaque and no key discovery or decryption is performed.
Decryption, secret-key processing, device control and attack attribution are not
implemented. A decoder row or a depth report is not a normative conformance
certificate.
