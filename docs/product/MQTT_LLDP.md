# MQTT and LLDP observations

Both protocols use the structured `product-framing/3` field carrier. A
range names bytes in the message. Follow the enclosing event's packet spans
to recover their capture locations.

## MQTT

The extensions feature includes a cleartext TCP reader based on the
[MQTT 3.1.1](https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html)
and [MQTT 5.0](https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html)
control packet formats. A named CONNECT can select this parser on any port.
On TCP 1883 a validated packet can also select the reader midstream. A
PUBLISH crossing the probe budget can qualify by its fixed header, complete
topic and any required packet identifier.

Each direction tracks its own version and sender role from CONNECT or
CONNACK. A gap clears that evidence. Without a version, the reader leaves
ambiguous PUBLISH and subscription tails opaque. It checks fixed flags and
minimal Remaining Length encoding and uses the declared end to separate
coalesced packets. It reports packet types, keepalive, selected flags, QoS,
identifiers, topic lengths and digests, subscription options and selected
reply codes. A subscription list contains at most 128 entries.
When the sender is known, control packets and reason codes must agree
with that direction. For AUTH, an omitted reason implies success and
therefore a server sender. No field is invented for the omitted octet.
An explicit AUTH property block must include Authentication Method.
Shared subscription filters need a nonempty group without wildcards,
a nonempty filter and No Local set to zero. Server Reference is checked
against the redirect reasons in CONNACK and DISCONNECT.

### MQTT 5.0 properties

The reader recognizes the 27 property identifiers in Table 2-4 of the
[OASIS standard](https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html).
It checks each block against its declared length, packet context, wire types,
integer ranges, UTF-8 rules and duplicate restrictions. A CONNECT packet
can have a separate Will block after the client identifier. Each block
admits at most 128 properties. User properties can repeat. Subscription
identifiers can repeat only on server PUBLISH packets.

`fields.mqtt_properties` and `fields.mqtt_will_properties` preserve wire
order. Each entry gives the numeric `id`, property `name`, wire `type`,
message-relative `start` and exclusive `end` of the identifier and value,
and a numeric `value` for integers. Other values are null. The array range
includes the length prefix. The `property_bytes` and `will_property_bytes`
counts exclude it. An encoded zero length yields an empty array. A packet
that omits the property block has no corresponding field.

An empty PUBLISH topic needs an observed v5 layout and a nonzero Topic
Alias in that packet. The issue `topic_alias_not_resolved` leaves the
mapping open. The reader does not check negotiated limits across directions,
verify authentication exchanges, validate payload formats, track deliveries
or subscriptions, interpret encrypted sessions or establish device effects.

The fields omit property text and binary contents, including authentication
material, user property pairs and correlation data. They also omit client
identifiers, user names, passwords and application content. Lengths and
source ranges remain visible. The recording retains all captured bytes.

## LLDP

The link observer reads Ethernet type `0x88cc` including supported VLAN
encapsulation. It requires one chassis ID, one port ID and one two-octet
time to live, in order, and an empty End TLV. A zero lifetime indicates a
shutdown advertisement. The observer stops at End so Ethernet padding
is outside the message. The limit of 128 TLVs includes End.

The reader exposes identifiers, system and port descriptions, system name,
supported and enabled capabilities and management addresses. It records
whether enabled capabilities form a subset of the advertised capabilities.
Organizational TLVs carry an OUI, subtype and payload digest. Other unknown
values are hashed. These are observations from an
[IEEE 802.1AB](https://1.ieee802.org/maintenance/802-1ab/) subset.
They do not establish physical adjacency, device ownership, neighbor
lifetimes between captures or support for vendor TLV semantics.
