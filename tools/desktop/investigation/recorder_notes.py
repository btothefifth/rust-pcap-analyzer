"""What a recorder wrote into a PCAPNG file beside the packets.

The names and addresses of its interfaces, its computer, its filter and the comments of people
stand in the blocks that a case needs to read the packets. So whoever saves packets saves these
as well, and has to see them before.
"""

import struct
from ipaddress import ip_address

from tools.evidence.containers import SHB

_SECTION, _INTERFACE, _PACKET = 0x0A0D0D0A, 1, 6
# Where the options begin in each kind of block, and which of them have a text.
_TEXTS = {
    _SECTION: {1: "comment", 2: "hardware", 3: "system", 4: "application"},
    _INTERFACE: {
        **{1: "comment", 2: "interface", 3: "description"},
        **{11: "filter", 12: "system", 15: "hardware"},
    },
    _PACKET: {1: "comment"},
}
# The addresses of an interface, and how many bytes each has before its mask.
_ADDRESSES = {4: 4, 5: 16, 6: 6, 7: 8}
# These only say how to read a time or a packet.
_NUMBERS = {_SECTION: (), _INTERFACE: (8, 9, 10, 13, 14, 16, 17), _PACKET: (2, 3, 4, 5, 6, 7)}
SHOWN = 50
_LONGEST = 200


def _options(raw, at, endian):
    end = len(raw) - 4
    while at + 4 <= end:
        code, size = struct.unpack_from(endian + "HH", raw, at)
        if not code:
            return
        yield code, raw[at + 4 : min(end, at + 4 + size)]
        at += 4 + (size + 3) // 4 * 4


def _text(kind, code, value):
    """The kind of a note and its text, or None for the text if nobody can read it here."""
    if kind == _INTERFACE and code in _ADDRESSES:
        size = _ADDRESSES[code]
        address = value[:size]
        if len(address) < size:
            return "address", None
        return "address", str(ip_address(address)) if size in (4, 16) else address.hex(":")
    name = _TEXTS[kind].get(code)
    if name == "filter":
        # It begins with 0 if it is a text, and is a program for the system otherwise.
        value = value[1:] if value[:1] == b"\0" else None
    if name is None or value is None:
        return name or "other", None
    text = value.decode("utf-8", "replace").rstrip("\0")
    return name, text if len(text) <= _LONGEST else text[:_LONGEST] + "…"


def _notes(raw):
    """The notes of one block, and whether it describes an interface."""
    # The length of a block stands at its beginning, in the order of bytes that it uses.
    endian = "<" if struct.unpack_from("<I", raw, 4)[0] == len(raw) else ">"
    (kind,) = struct.unpack_from(endian + "I", raw)
    if kind == _PACKET:
        (kept,) = struct.unpack_from(endian + "I", raw, 20)
        at = 28 + (kept + 3) // 4 * 4
    elif kind in _TEXTS:
        at = 24 if kind == _SECTION else 16
    else:
        return False, []
    options = _options(raw, at, endian)
    return kind == _INTERFACE, [
        _text(kind, code, value) for code, value in options if code not in _NUMBERS[kind]
    ]


def listed(originals):
    """How many interfaces these records describe, and each note once. A PCAP file has none."""

    def place(key):
        n, frame = key
        about = frame.startswith("metadata-")
        return n, not about, int(frame.removeprefix("metadata-"))

    sections = {n for (n, _), raw in originals.items() if raw.startswith(SHB)}
    interfaces, found = 0, {}
    for key in sorted(originals, key=place):
        if key[0] in sections:
            described, notes = _notes(originals[key])
            interfaces += described
            found |= dict.fromkeys(notes)
    notes = [dict(kind=kind, text=text) for kind, text in found]
    return dict(interfaces=interfaces, notes=notes[:SHOWN], more=len(notes[SHOWN:]))
