# SMB2 on Direct TCP

The stream and product readers inspect the [Direct TCP prefix](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/1dfacde4-b5c7-4494-8a14-a09d3ab4cc83)
and the four-byte SMB2 signature on any TCP port. The first byte must be
zero. The next three bytes give the payload size in network byte order.
A message event covers exactly that payload. Its half-open offsets start
at the first SMB2 byte, excluding the prefix. Use the event's evidence
spans to locate bytes across TCP segments.

## Compound commands

The top-level command, flags, message ID, session ID and next-command
offset describe the first header. The `commands` array includes that
header and every subsequent header. Each entry records `start`,
`header_end` and `end`, including any padding before the next command.
A nonzero `next_command_offset` is relative to its own header. It must
advance by a multiple of eight and leave a complete header in this frame.
`compound_tail_decoded` indicates that multiple headers were read. It
makes no claim about the completeness of their command bodies.

The [synchronous header](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/fb188936-5050-48d3-b350-dc43059638a4)
carries a tree ID. The [asynchronous header](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/ea4560b7-90da-4803-82b5-344754b92a79)
carries an asynchronous ID instead. IDs retain the transmitted values,
including placeholders for related operations. A response has a status
and credits granted. A request has credits requested. The reader names
command `0x13` as a server notification only when the header sets both
the server-to-client and asynchronous flags. The signing flag
is a wire observation. The reader does not verify signatures, resolve
identities, correlate operations or establish a session.

## Negotiation

A synchronous [NEGOTIATE request](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/e14db7ff-763a-4263-8b10-0c3944f52fc5)
with a body exposes its dialect list. A [successful response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/63abf97c-0d09-47e2-88d6-6bfa552949a5)
reports the revision, maximum transfer sizes and security buffer length.
Revision `0x02ff` is a wildcard. Both forms expose security mode and
capability bits. With dialect `0x0311`, the reader checks the alignment,
order and extent of declared [context envelopes](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/15332256-522e-4a53-8cd7-0bd17678a2f7).
Their values and required combinations remain unchecked.

A bare 64-byte header remains a header observation. Nonzero-status
response bodies, other commands, security data and context values stay
opaque. The reader recognizes [encryption](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/d6ce2327-a4c9-4793-be66-7b5bad2175fa)
and [compression](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/1d435f21-9a21-4f4c-828e-624a176cf2a0)
signatures and checks minimum envelope sizes only. It never decrypts or
decompresses. Raw capture bytes and separately requested evidence payloads
can still contain sensitive information.

The decoder accepts at most 64 commands per frame, 128 dialects per
request and 64 contexts per negotiation. An invalid body or exceeded
list bound produces an issue for that framed payload. The following frame
can still be inspected. Invalid transport framing ends the current run of
contiguous bytes. Configured stream and event budgets apply separately.
