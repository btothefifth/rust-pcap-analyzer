# ICMPv6 Neighbor Discovery

The stream and product readers add `neighbor_discovery` to ICMPv6 transport
metadata for types 133–137. The object identifies the message `kind` and gives
a framing `status`. The surrounding event retains its checksum verdict and
source evidence. See [RFC 4861 §4](https://datatracker.ietf.org/doc/html/rfc4861#section-4).

| Type | Kind | Fixed bytes | Additional observations |
| --- | --- | ---: | --- |
| 133 | Router Solicitation | 8 | Options only |
| 134 | Router Advertisement | 16 | Advertised hop limit, managed and other configuration flags, router lifetime in seconds, reachable time and retransmission timer in milliseconds |
| 135 | Neighbor Solicitation | 24 | Target address |
| 136 | Neighbor Advertisement | 24 | Target address and router, solicited and override flags |
| 137 | Redirect | 40 | Target and destination addresses |

For `framed` messages, `field_ranges` gives half-open byte ranges for the
fixed observations. Each option records its type, offset and length in bytes,
in wire order, including duplicates and unknown types. An MTU option also
reports the advertised MTU from bytes 4–7 of that option. Resolve all offsets
from the ICMPv6 type byte through the event's evidence spans. The offsets
and range endpoints use decimal strings.

The reader checks code zero, the fixed extent and up to 64 complete options
with nonzero lengths in eight-byte units. Prefix Information requires 32
bytes and a prefix length of at most 128 bits. MTU requires eight bytes.
The reader withholds all body fields and options on `incomplete_datagram`,
`unsupported_code`, `short_header`, `short_option`, `invalid_option_length`,
`invalid_prefix_length` or `option_limit`.

Framing is independent of the enclosing checksum verdict. Receiver validation,
including the outer hop limit, source and destination rules, fragmentation
policy and option applicability, remains outside this reader. The recorded
bytes establish no host identity, neighbor cache entry, route or reachability.
