"""What the writer of synthetic traffic sends, noted while it decides it. Nothing here is read
from a capture, and nothing comes from the programs that are checked.

Three lists are kept: every record of every file, every connection, and every message of the three
industrial protocols with its points and the request that it answers."""

import hashlib
import json
import struct
from array import array
from typing import NamedTuple

# Where a record is in its file and how long it is there, when it was captured, how much of it was
# kept, how long it was, which connection it belongs to, and the digest of all its bytes.
RECORD = struct.Struct("<QIqIII32s")
# The number of a time that no whole nanosecond gives, and of a packet of no known connection.
UNTIMED, NOBODY = -(2**63), 0xFFFFFFFF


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


def point(kind, operation, number, value=None, form=None, *, quality=None, **more):
    quality = None if quality is None else sorted(quality)
    return Point("point", kind, operation, number, number, value, form, quality, **more)


class Packet(tuple):
    """A record as `Plant` keeps it, with its time, its bytes and its length, and what only the
    writer knows of it."""

    connection = NOBODY
    payload = 0
    # The number of the file, and that of the record in it.
    place = None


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
    # Whether nobody can tell from the packets which request and reply belong together.
    ambiguous: bool = False


class Connection(NamedTuple):
    number: int
    transport: str
    ends: tuple
    opened: int
    # None if it was open at the end.
    closed: int | None
    # The number of packets and the bytes of their payload, by the number of the file.
    files: dict


class Book:
    """The lists while they are written."""

    def __init__(self):
        self.connections = {}
        self.opened = self.told = 0
        self.waiting = []

    def connect(self, transport, client, server, now):
        """A new connection and its number."""
        number, self.opened = self.opened, self.opened + 1
        self.connections[number] = Connection(number, transport, (client, server), now, None, {})
        return number

    def close(self, number, now):
        self.connections[number] = self.connections[number]._replace(closed=now)

    def tell(self, connection, protocol, kind, side, time, offset, packets, head, points, **more):
        """Note a message, and return its number."""
        number, self.told = self.told, self.told + 1
        self.waiting.append(
            Message(
                *(number, connection, protocol, kind, side, time, offset, packets, head, points),
                **more,
            )
        )
        return number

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
                counts = self.connections[packet.connection].files.setdefault(number, [0, 0])
                counts[0] += 1
                counts[1] += packet.payload
        return bytes(records)

    def messages(self):
        """Those of which every packet is in a file now."""
        waiting, self.waiting = self.waiting, []
        for message in waiting:
            if message.packets[-1].place is None:
                self.waiting.append(message)
            else:
                yield message._replace(packets=[packet.place for packet in message.packets])

    def ended(self, end):
        """The connections that say nothing after a moment, or all without one."""
        for number, connection in list(self.connections.items()):
            if end is None or connection.closed is not None and connection.closed < end:
                yield self.connections.pop(number)


def line(message):
    """One line for each, with the connection first, so that a reader can find its own."""
    number, connection, *rest = message
    return f"{connection}\t{json.dumps([number, *rest], separators=(',', ':'))}\n"


def records(path):
    """Every record that was noted of a file, or None if nobody noted them."""
    if not path.is_file():
        return None
    return map(Record._make, RECORD.iter_unpack(path.read_bytes()))


class Written:
    """The lists of a run that is over."""

    def __init__(self, folder):
        self.folder = folder
        self.connections = [
            _connection(json.loads(text)) for text in _text(folder / "connections").splitlines()
        ]
        self.connections.sort()
        # Where the lines of each connection are, because all of them together can be too many.
        self.lines, at = {}, 0
        with (folder / "messages").open("rb") as stream:
            for text in stream:
                self.lines.setdefault(int(text.partition(b"\t")[0]), array("Q")).append(at)
                at += len(text)

    def records(self, number):
        return records(self.folder / f"{number}.records")

    def messages(self, connection):
        """The messages of one connection in the order of their numbers."""
        found = []
        with (self.folder / "messages").open("rb") as stream:
            for at in self.lines.get(connection, ()):
                stream.seek(at)
                number, *rest = json.loads(stream.readline().partition(b"\t")[2])
                message = Message(number, connection, *rest)
                points = [Point(*one) for one in message.points]
                found.append(message._replace(points=points))
        return sorted(found, key=lambda message: message.number)


def _text(path):
    return path.read_text()


def _connection(row):
    number, transport, ends, opened, closed, files = row
    files = {int(n): counts for n, counts in files.items()}
    return Connection(number, transport, tuple(map(tuple, ends)), opened, closed, files)
