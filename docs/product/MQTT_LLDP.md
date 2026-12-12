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

Each direction tracks its own observed version from CONNECT or CONNACK.
Without that evidence the reader retains the common fields and identifies
version-dependent tails as opaque. It checks the fixed flags and minimal
Remaining Length encoding and uses the declared end to separate coalesced
packets. It reports packet types, keepalive, selected flags, QoS, identifiers,
topic lengths and digests, subscription options and selected reply codes.
A subscription list contains at most 128 entries. Application content,
user names and passwords are omitted from these fields. The recording
still contains all captured bytes.

The parser bounds v5 property blocks by their encoded lengths. It does
not resolve broker topic aliases, track deliveries or subscription state,
interpret encrypted sessions or claim operational effects.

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
