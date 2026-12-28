"""What the writer of synthetic traffic sends, noted while it decides it. Nothing here is read
from a capture, and nothing comes from the programs that are checked.

Three lists are kept: every record of every file, every connection, and every message of the three
industrial protocols with its points and the request that it answers."""

import gzip
import hashlib
import json
import struct
from typing import NamedTuple

# Where a record is in its file and how long it is there, when it was captured, how much of it was
# kept, how long it was, which connection it belongs to, and the digest of all its bytes.
RECORD = struct.Struct("<QIqIII32s")
# The number of a time that no whole nanosecond gives, and of a packet of no known connection.
UNTIMED, NOBODY = -(2**63), 0xFFFFFFFF
# The bits of a TCP segment that open and end a connection.
FIN, SYN, RST = 1, 2, 4


class Record(NamedTuple):
    offset: int
    length: int
    time: int
    kept: int
    size: int
    connection: int
    sha256: bytes


class Point(NamedTuple):
    """One thing that a message names, in the words of docs/search/POINTS.md."""

    item: str
    # The encoding, or the space of a Modbus register.
    type: str | None
    operation: str
    first: int | None = None
    last: int | None = None
    # An exact decimal number as text.
    value: str | None = None
    form: str | None = None
    # The marks that are set, in the order of the alphabet. None if the encoding has none.
    quality: list | None = None
    status: int | None = None
    # On what the time of the station rests, the time, and whether the station doubts it.
    time: list | None = None
    details: dict = {}
    # Where the value begins, or what names the point if it has no value: the number of the byte in
    # the message, and in a finished list the file and the number of the packet that has it.
    place: int | tuple | None = None


def point(kind, operation, number, value=None, form=None, *, quality=None, **more):
    quality = None if quality is None else sorted(quality)
    return Point("point", kind, operation, number, number, value, form, quality, **more)


class Packet(tuple):
    """A record as `Plant` keeps it, with its time, its bytes and its length, and what only the
    writer knows of it."""

    connection = NOBODY
    # Which side sent it, the bytes of its payload, and the bits of TCP.
    side = payload = flags = 0
    # The number of the file, and that of the record in it.
    place = None
    # The number of the packet in its connection, and when the other side sent the one before it.
    nth = heard = None


class Partner(NamedTuple):
    """The other half of a pair, as far as the rows of the one half speak of it."""

    number: int
    side: int
    time: int
    offset: int
    nth: int
    begin: tuple
    packets: list
    head: dict
    refuses: bool


class Message(NamedTuple):
    """One message as it was sent."""

    number: int
    connection: int
    protocol: str
    # What it was sent for. This names it in a receipt.
    kind: str
    # 0 for the side that opened the connection.
    side: int
    # Of the packet that it begins in, and the place of its first byte there.
    time: int
    offset: int
    # The file and the number of each packet that has a part of it.
    packets: list
    # The numbers of the message as a whole.
    head: dict
    points: list
    # Whether the protocol asks for a reply to it.
    asks: bool = False
    # The request that it answers, and whether it refuses that.
    answers: int | None = None
    refuses: bool = False
    # The request that caused it, where the protocol has no number for that.
    follows: int | None = None
    # When the messages were sent of which nobody can tell from the packets whether they belong
    # to this one. True until that is known.
    ambiguous: list | bool = False
    # The packet that it begins in: its number in the connection, and the file and the number
    # there. A packet that was split on the way can have pieces before that one.
    nth: int | None = None
    begin: tuple | None = None
    # When the other side sent its last packet before this message.
    heard: int | None = None
    partner: Partner | None = None


class Connection(NamedTuple):
    number: int
    transport: str
    ends: tuple
    opened: int
    # None if it was open at the end.
    closed: int | None
    # What it has in each file.
    files: dict
    # What the devices speak, if the program knows signs of it.
    protocol: str | None = None

    @property
    def ended(self):
        """The first file with all of its end, or None. The end is a reset, or that both sides say
        so. After that nobody can answer."""
        flags = [0, 0]
        for number, share in sorted(self.files.items()):
            flags = [a | b for a, b in zip(flags, share.flags, strict=True)]
            if any(each & RST for each in flags) or all(each & FIN for each in flags):
                return number
        return None


class Share(NamedTuple):
    """The packets of a connection in one file."""

    # How many packets each side sent, and how many bytes of payload.
    counts: list
    sizes: list
    first: int
    last: int
    # Who sent the first one.
    side: int
    # The bits that open and end a connection, for each side.
    flags: list

    @property
    def packets(self):
        return sum(self.counts)

    @property
    def payload(self):
        return sum(self.sizes)

    def __add__(self, other):
        return Share(
            [a + b for a, b in zip(self.counts, other.counts, strict=True)],
            [a + b for a, b in zip(self.sizes, other.sizes, strict=True)],
            *(self.first, other.last, self.side),
            [a | b for a, b in zip(self.flags, other.flags, strict=True)],
        )


class Book:
    """The lists while they are written."""

    def __init__(self):
        self.connections = {}
        self.opened = self.told = 0
        # The packets of each connection until now, when each side sent the last one, and the
        # messages that are not complete.
        self.counts, self.heard, self.waiting = {}, {}, {}

    def connect(self, transport, client, server, now, protocol=None):
        """A new connection and its number."""
        number, self.opened = self.opened, self.opened + 1
        self.connections[number] = Connection(
            *(number, transport, (client, server), now, None, {}, protocol)
        )
        self.counts[number], self.heard[number] = 0, [None, None]
        return number

    def close(self, number, now):
        self.connections[number] = self.connections[number]._replace(closed=now)

    def tell(self, connection, protocol, kind, side, time, offset, packets, head, points, **more):
        """Note a message, and return its number."""
        number, self.told = self.told, self.told + 1
        self.waiting[number] = Message(
            *(number, connection, protocol, kind, side, time, offset, packets, head, points),
            **more,
        )
        return number

    def unclear(self, first):
        """Of the messages from this one on that say so, nobody can tell which belong together."""
        group = [m for n, m in self.waiting.items() if n >= first and m.ambiguous]
        for one in group:
            others = [m.time for m in group if m.side != one.side]
            self.waiting[one.number] = one._replace(ambiguous=others)

    def file(self, number, packets):
        """The packets of a file in their order. Return its records."""
        records, at = bytearray(), 24
        for n, packet in enumerate(packets, 1):
            time, data, size = packet
            packet.place = number, n
            head = struct.pack("<IIII", *divmod(time, 10**9), len(data), size)
            sha = hashlib.sha256(head + data).digest()
            length = 16 + len(data)
            records += RECORD.pack(at, length, time, len(data), size, packet.connection, sha)
            at += length
            if packet.connection != NOBODY:
                self.counts[packet.connection] += 1
                packet.nth = self.counts[packet.connection]
                heard, side = self.heard[packet.connection], packet.side
                packet.heard, heard[side] = heard[1 - side], time
                counts, sizes, flags = ([0, 0] for _ in range(3))
                counts[side], sizes[side] = 1, packet.payload
                flags[side] = packet.flags & (SYN | FIN | RST)
                share = Share(counts, sizes, time, time, side, flags)
                files = self.connections[packet.connection].files
                files[number] = files[number] + share if number in files else share
        return bytes(records)

    def messages(self, last=False):
        """Those that are complete now, with the number of the file that they begin in: every packet
        is in a file, also those of the other half, and a request has its reply, or gets none."""
        half = {m.answers: n for n, m in self.waiting.items() if m.answers is not None}
        half |= {n: asked for asked, n in half.items()}
        for number, message in list(self.waiting.items()):
            if number not in self.waiting or message.packets[-1].place is None:
                continue
            other = self.waiting.get(half.get(number))
            if other and other.packets[-1].place is None:
                continue
            if not other and message.asks and not last:
                if self.connections[message.connection].closed is None:
                    continue
            for one, two in ((message, other), (other, message)) if other else ((message, None),):
                yield self._complete(one, two)
                del self.waiting[one.number]

    @staticmethod
    def _complete(message, other):
        def places(one):
            return [packet.place for packet in one.packets]

        def begin(one):
            """The first byte need not be in the first piece of a split packet."""
            return next(packet for packet in one.packets if packet[0] == one.time)

        partner = other and Partner(
            *(other.number, other.side, other.time, other.offset),
            *(begin(other).nth, begin(other).place, places(other), other.head, other.refuses),
        )
        first = begin(message)
        return first.place[0], message._replace(
            points=[one._replace(place=one.place.place) for one in message.points],
            **dict(packets=places(message), nth=first.nth, begin=first.place, heard=first.heard),
            partner=partner,
        )

    def ended(self, end):
        """The connections that say nothing after a moment, or all without one."""
        for number, connection in list(self.connections.items()):
            if end is None or connection.closed is not None and connection.closed < end:
                del self.counts[number], self.heard[number]
                yield self.connections.pop(number)


def note(folder, messages):
    """Add messages to the lists, one for each file of the recording. They repeat themselves so
    much that a tenth of the room is enough for them."""
    lines = {}
    for file, message in messages:
        lines.setdefault(file, []).append(json.dumps(message, separators=(",", ":")) + "\n")
    for file, found in lines.items():
        with gzip.open(folder / f"{file}.messages", "ab", 5) as stream:
            stream.write("".join(found).encode())


def records(path):
    """Every record that was noted of a file, or None if nobody noted them."""
    if not path.is_file():
        return None
    return map(Record._make, RECORD.iter_unpack(path.read_bytes()))


class Written:
    """The lists of a run that is over."""

    def __init__(self, folder):
        self.folder = folder
        with (folder / "connections").open() as lines:
            self.connections = sorted(_connection(json.loads(line)) for line in lines)

    def records(self, number):
        return records(self.folder / f"{number}.records")

    def messages(self, file):
        """The messages that begin in a file, by their connection and in the order of their
        numbers. There can be too many of all files for the memory."""
        path, found = self.folder / f"{file}.messages", {}
        if path.is_file():
            with gzip.open(path, "rt") as lines:
                for message in sorted(_message(json.loads(line)) for line in lines):
                    found.setdefault(message.connection, []).append(message)
        return found


def _message(row):
    message = Message(*row)
    partner = message.partner and _placed(Partner(*message.partner))
    points = [Point(*one)._replace(place=tuple(one[-1])) for one in message.points]
    return _placed(message)._replace(points=points, partner=partner)


def _placed(one):
    return one._replace(begin=tuple(one.begin), packets=[tuple(each) for each in one.packets])


def _connection(row):
    number, transport, ends, opened, closed, files, protocol = row
    files = {int(n): Share(*share) for n, share in files.items()}
    ends = tuple(map(tuple, ends))
    return Connection(number, transport, ends, opened, closed, files, protocol)
