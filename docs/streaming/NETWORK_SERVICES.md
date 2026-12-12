# Datagram observations

`pcap-stream` and all `pcap-product` profiles use the same readers. A
protocol candidate can coexist with another candidate. Decoding never
joins parts of two UDP datagrams. Field offsets are half-open and relative
to the complete datagram payload. Resolve them through the message's
evidence spans, including when several packet records contributed to it.

## Time transfer

The NTP reader accepts version 3 or 4 time packets in modes 1–5 on UDP
123, with a 48-byte header and word-aligned remainder. It reports the leap
indicator, version, mode, stratum, signed poll and precision exponents,
root delay and dispersion, reference ID and four timestamps. The two
32-bit words in each timestamp retain the transmitted fraction. No era
or host clock correction is inferred. A zero timestamp is unspecified.
A stratum-zero code can be a Kiss-o’-Death indication. The remainder
stays opaque because extension fields and authentication material can
overlap in length. See [RFC 5905 §§7–8](https://www.rfc-editor.org/rfc/rfc5905#section-7)
and [RFC 7822](https://www.rfc-editor.org/rfc/rfc7822).

A mode-3 client's nonzero transmit timestamp and a mode-4 server's
origin timestamp supply the same candidate key. A unique opposite-direction
pair can therefore appear in the transaction output. Reuse and ambiguous
detection must remain visible. No timestamp proves a server's identity or
the correctness of its clock.

## DHCP

The IPv4 reader checks the BOOTP header and magic cookie. It follows
option overload into the file and server-name regions and joins repeated
option data in wire processing order while retaining each source range.
Selected options expose addresses, lists of routers, DNS or NTP servers,
lease duration, message type, host name and vendor class. Text can contain
device identifiers. Unknown data stays digest-bound. See
[RFC 2132](https://www.rfc-editor.org/rfc/rfc2132) and the option
[concatenation rules in RFC 3396](https://www.rfc-editor.org/rfc/rfc3396#section-5).

DHCPv6 distinguishes ordinary messages with a 24-bit transaction ID from
relay messages with a hop count, link and peer addresses. The reader
supports message types 1–13, nested relay-message options, identity
associations, addresses and prefixes with their lifetimes, requested options,
DNS servers and selected status and timing fields. DUID types and digests
are visible. See [RFC 9915](https://www.rfc-editor.org/rfc/rfc9915).
A bounded probe can select an option crossing its prefix on ports 546/547.
The complete datagram still has to supply every declared value. Each DHCP
version limits inspection to 256 options. The v6 parser also caps nesting
at 12. Neither reader maintains a lease database or verifies server behavior.

## QUIC

The long-header reader follows the version and connection-ID envelope of
[RFC 8999](https://www.rfc-editor.org/rfc/rfc8999). It distinguishes
[version 1](https://www.rfc-editor.org/rfc/rfc9000#section-17) from
[version 2](https://www.rfc-editor.org/rfc/rfc9369#section-3), including
the changed packet type bits. It reads visible Initial, 0-RTT and Handshake
lengths, Retry and version negotiation. A protected length must leave room
for the [header protection sample](https://www.rfc-editor.org/rfc/rfc9001#section-5.4.2).
Negotiation requires a nonempty aligned list of nonzero versions. There are
limits of 64 packets and 256 offered versions. The coalescing subset requires
matching destination IDs and versions. Unknown versions on port 443 stop
at invariant information. Short headers, packet number recovery, payload
decryption, certificate checks and Retry integrity are outside this profile.

## Cross-check

`python3 -B -m scripts.compare_services --product target/debug/pcap-product --scratch out`
uses five generated, checksum-valid packets and an installed TShark in
offline mode. It checks 26 specific fields, with explicit QUIC dispatch
on UDP 443. The comparison complements the Rust range and malformed-input
tests and the Python CLI pairing tests. It cannot certify every extension.
