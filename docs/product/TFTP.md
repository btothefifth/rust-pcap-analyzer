# TFTP datagrams

The product reader implements the six packet shapes from
[RFC 1350 §5](https://www.rfc-editor.org/rfc/rfc1350.html#section-5)
and [RFC 2347](https://www.rfc-editor.org/rfc/rfc2347.html). Look for
`protocol.message` events with protocol `tftp` in the `it-full` or
`ics-full` profile. Fields use [product-framing/2](SERVICE_FIELDS.md).
The decoder checks the opcode, required fields and terminators for one
UDP payload. A match can coexist with another protocol. For example, a
DNS transaction ID of 3 can resemble the start of a TFTP DATA packet.

Read and write requests carry the filename's byte length and SHA-256
without its terminator, the lowercase mode and the option count.
Filenames, option text, error strings and file contents stay out of this
projection. DATA and ACK expose the transmitted block number. DATA also
gives the number of payload bytes. An ERROR exposes its code and the
length of the message before the terminator.

## Option fields

Read requests, write requests and option acknowledgements use the same
option reader. Names are case insensitive. A range for a numeric option
identifies its decimal digits in the packet, excluding the terminator.

| Wire option | Field | Accepted values |
| --- | --- | --- |
| [blksize](https://www.rfc-editor.org/rfc/rfc2348.html) | `block_size` | 8 to 65,464 octets |
| [timeout](https://www.rfc-editor.org/rfc/rfc2349.html) | `timeout_seconds` | 1 to 255 |
| [tsize](https://www.rfc-editor.org/rfc/rfc2349.html) | `transfer_size` | Zero on a read request. Otherwise an unsigned 64-bit octet count in this implementation |
| [windowsize](https://www.rfc-editor.org/rfc/rfc7440.html) | `window_size` | 1 to 65,535 blocks |

Requests have a 512-octet total limit. The reader accepts up to 32
distinct option names. It checks the pairs for completeness, counts
unknown options and leaves their meaning open. Acknowledgements require
at least one pair. DATA permits zero through 65,464 payload octets.
A single datagram cannot establish accepted options, the transfer's
end or the contents of a reconstructed file.
