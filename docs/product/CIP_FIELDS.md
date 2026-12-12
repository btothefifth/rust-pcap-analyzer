# EtherNet/IP and CIP fields

Use the `industrial` feature with the `ics-core` or `ics-full` product profile.
The TCP reader accepts encapsulation units split across packets or coalesced
in one packet. The UDP registry admits ListServices, ListIdentity and
ListInterfaces. Both require an envelope and command data that pass the
decoder's checks. A port number alone establishes no identity.

## Session and discovery observations

Each product event places the captured command, session handle and
encapsulation status in `data.fields`. Look for `command_name`,
`encapsulation_status_name`, and `sender_context_sha256`. A zero status in
a request is part of the header. Only a captured reply can describe a
response. A nonzero encapsulation status suppresses success-body parsing.
CIP general status and additional status words belong to a separate layer.

| Command | Observation |
| --- | --- |
| RegisterSession | Protocol version, options and `session_role` based on a zero or nonzero handle. Versions other than 1 and nonzero options are marked unsupported. |
| UnregisterSession | Request with an empty command body. No response is synthesized. |
| ListIdentity | A response retains ordered `encapsulation_items`. An IPv4 CIP Identity item carries encapsulation version, socket family and port, vendor, device type, product code, revision, status and state. |
| ListServices | Communications items include protocol version, capability bits for TCP encapsulation and UDP class 0 or 1, and a digest of the name. |
| ListInterfaces | Empty request or counted reply. Unknown interface and discovery items keep their extents and digests. |
| SendRRData, SendUnitData | Interface handle, timeout and ordered `cpf_item_observations` for the CIP interface. A different interface remains opaque. |

Session roles describe one unit. Handles and context digests can repeat.
The decoder does not pair requests, confirm session establishment or infer
the active lifetime of a connection. The identity socket uses network byte
order. For example, `00 02 af 12` encodes IPv4 family 2 and port 44818.
Adjacent `34 12` in a vendor-ID field encodes 4660 in little-endian order.
An identity announcement does not verify the endpoint.

## Reading a message

The product array `cip_service_observations` links to the Common Packet Format
(CPF) item by zero-based `item_ordinal`. For an unconnected data item, the
depth report places the same interpretation under `cpf[i]` in `value.data`.
All offsets are half-open and relative to the beginning of the encapsulation
unit. Map them through the event's evidence spans for packet coordinates.

- A SendRRData null address followed by unconnected item `0xb2` carries
  a message-router request or response. The low seven service bits and the
  response bit are separate fields. For example, `8e 00 14 02 34 12 cd ab`
  has service 14, general status 20 and two additional words 4660 and 43981.
- Requests retain ordered logical segments and their byte extents in
  `path_segments` (depth `path`). The decoder handles 8-, 16- and 32-bit
  logical IDs, ANSI extended symbols, port segments and format-4 electronic
  keys. It checks padding, stops at the first unsupported segment and
  marks the remaining tail opaque. Get_Attribute_List preserves duplicate IDs.
- Multiple_Service_Packet offsets refer to the start of the service data.
  The table must cover all child bytes in order with the same direction as
  the parent. General status 30 retains embedded errors. An ordinary failure
  can omit the table.
- Only the exact Connection Manager class 6, instance 1 path selects
  Unconnected_Send, Forward_Open, Large_Forward_Open and Forward_Close
  requests. The nested request, route or connection path is bounded by its
  declared length. A successful reply with a matching layout can yield
  `forward_open_reply_candidate`. The response carries no addressed path.
- Connected item `0xb1` retains a digest. An arbitrary first word does not
  establish a sequence or message-router header. The separate `IoSession`
  library API requires a scoped binding with explicit payload interpretation.

Service data, symbol text, link addresses, sender context, identity
addresses, serial numbers and names use SHA-256 for opaque content.
Digests can reveal equality and low-entropy values may be guessable.
Selected protocol fields such as connection IDs, connection serials and
timing declarations remain visible. Original captures and explicitly
requested raw payloads can contain private bytes.

## Limits and verification

The default registry probe needs a complete unit in its first 4,096 bytes
to select the decoder for a contiguous TCP direction or a UDP datagram.
After selection the product admits up to 65,536 bytes per unit, 64 CPF or
discovery items, 128 segments per path, and 16 nested message levels
including the root.
The shared default element budget is 1,024 for table items, messages,
segments, additional status words and attribute IDs. Recursive calls share
that budget and a work counter. A unit beyond a fixed decoder bound in
an already selected TCP stream produces a framing issue. Earlier messages
remain available. The depth API reports exhausted service budgets as
`limit_exceeded` and also checks caller limits for input, provenance,
fields and output. A malformed inner extent cannot continue into the next
framed TCP unit.

The offline tests in `crates/product/tests/it/cip_fields.rs` exercise both
CLIs, including a split path followed by a coalesced unit. Run
`cargo test --locked --offline -p pcap-evidence-product --test it cip_fields`.
The existing scoped I/O tests run with
`cargo test --locked --offline -p pcap-evidence-protocols -- cip`.

Public references include [ODVA's common services overview](https://www.odva.org/wp-content/uploads/2021/03/QS1-CS1-EtherNetIP-and-CIP-Safety-Virtual-2021-03.pdf#page=19),
[Rockwell Automation's response and offset examples](https://literature.rockwellautomation.com/idc/groups/literature/documents/pm/1756-pm020_-en-p.pdf#page=39)
and the [OpENer encapsulation implementation](https://github.com/EIPStackGroup/OpENer/blob/master/source/src/enet_encap/encap.c).
These references and synthetic checks do not establish normative
conformance, vendor-specific value semantics, authentication or device effects.
