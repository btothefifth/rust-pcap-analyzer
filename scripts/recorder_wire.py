"""What a mirror port shows of synthetic connections, and what is noted of it meanwhile."""

import struct
from ipaddress import ip_address
from itertools import count

from scripts import fixture_builder as build
from scripts.recorder_book import Book, Packet
from tools.tests.captures import CLIENT, DATA, SERVER, Plant

GRE = 47
# A longer message goes into several segments, if a profile does not say another length.
SEGMENT = 1400
# Ethernet, IPv4 and TCP without options, and what a tunnel puts before them.
_HEADERS, _OUTER, _GRE = 54, 20, 4


class Wire(Plant):
    """What a mirror port sends: perhaps inside a tunnel, and split if it is then too long."""

    def __init__(self, *, vlans=(), tunnel=False, split_bytes=None, segment_bytes=SEGMENT):
        super().__init__(vlans=vlans)
        self.tunnel, self.split, self.segment = tunnel, split_bytes, segment_bytes
        self.numbers = count(1)
        self.book = Book()
        # The number of each connection that is open, and the packets that were just sent.
        self.known, self.sent = {}, []

    def frame(self, raw, **options):
        if not self.tunnel:
            return self._keep(raw, **options)
        payload = struct.pack("!HH", 0, build.ETHERTYPE_IPV4) + raw[14 + 4 * len(self.vlans) :]
        tags = raw[12 : 14 + 4 * len(self.vlans)]
        step = self._step() or len(payload)
        number = next(self.numbers) & 0xFFFF
        ends = [ip_address(a).packed for a in ("198.51.100.1", "198.51.100.2")]
        for at in range(0, len(payload), step):
            more = 0x2000 if at + step < len(payload) else 0
            packet = build.ipv4(
                payload[at : at + step], GRE, *ends, identification=number, fragment=more | at // 8
            )
            self._keep(build.ETHERNET_ADDRESSES + tags + packet, **options)

    def _step(self):
        return self.split and self.split // 8 * 8

    def _keep(self, raw, **options):
        super().frame(raw, **options)
        self.records[-1] = packet = Packet(self.records[-1])
        self.sent.append(packet)

    def _place(self, at):
        """Which of the packets of a segment has this byte of its payload, and where."""
        head = 4 * len(self.vlans)
        if not self.tunnel:
            return 0, _HEADERS + head + at
        inner = _GRE + _HEADERS - 14 + at
        step = self._step() or inner + 1
        return inner // step, 14 + head + _OUTER + inner % step

    @property
    def scope(self):
        """How the workspace has to name the place of all packets."""
        path = ["gre:None@198.51.100.1,198.51.100.2"] if self.tunnel else []
        numbers = dict(section=0, interface=0, link_interface=None)
        return numbers | dict(vlans=list(self.vlans), tunnel_path=path)

    def connect(
        self, name, client=CLIENT, server=SERVER, *, port=None, service=502, speaks=None, **options
    ):
        port = port or 42000 + len(self.connections)
        ends = (client, port), (server, service)
        self.known[name] = self.book.connect("tcp", *ends, self.now, speaks)
        return super().connect(name, client, server, port=port, service=service, **options)

    def send(self, name, side, data=b"", *, flags=DATA, **options):
        self.sent = []
        super().send(name, side, data, flags=flags, **options)
        self._of(name, side, data, flags)

    def _of(self, name, side, data, flags=0):
        """Note whose packets were just sent."""
        for packet in self.sent:
            packet.connection, packet.side = self.known[name], side
        if self.sent:
            self.sent[0].payload, self.sent[0].flags = len(data), flags

    def say(self, name, side, protocol, *messages):
        """Send messages one after the other, as many in one segment as there is room for. Each is
        its bytes and what the book says of it. Return their numbers."""
        data, size = b"".join(message[0] for message in messages), self.segment
        segments = []
        for at in range(0, len(data), size):
            self.send(name, side, data[at : at + size])
            segments.append(self.sent)

        def place(at):
            """The packet with a byte of the data, and where it is there."""
            nth, offset = self._place(at % size)
            return segments[at // size][nth], offset

        numbers, at = [], 0
        for raw, kind, head, points, more in messages:
            # Every part of a split segment is needed to read it.
            parts = segments[at // size : (at + len(raw) - 1) // size + 1]
            packets = [packet for part in parts for packet in part]
            first, offset = place(at)
            told = self.book.tell(
                *(self.known[name], protocol, kind, side, first[0], offset, packets, head),
                [one._replace(place=place(at + one.place)[0]) for one in points],
                **more,
            )
            numbers.append(told)
            at += len(raw)
        return numbers

    def datagram(self, name, ends, side, data):
        """One UDP datagram. The first one makes the connection."""
        if name not in self.known:
            self.known[name] = self.book.connect("udp", *ends, self.now)
        (source, sport), (target, dport) = ends[side], ends[1 - side]
        addresses = ip_address(source).packed, ip_address(target).packed
        packet = build.ipv4(
            build.udp(data, *addresses, sport, dport), build.PROTOCOL_UDP, *addresses
        )
        kind = build.ETHERTYPE_IPV4
        for tag in reversed(self.vlans):
            packet = struct.pack("!HH", tag, kind) + packet
            kind = 0x8100
        self.sent = []
        self.frame(build.ethernet(packet, kind))
        self._of(name, side, data)

    def close(self, name):
        if name in self.connections:
            super().close(name)
        self.book.close(self.known.pop(name), self.now)
        self.connections.pop(name, None)
        return self


def address(network, n):
    return str(ip_address(network) + 1 + n)


class Stream:
    """Connections that take turns. `take` says what happens at one moment."""

    # What the search has messages of.
    protocol = None

    def __init__(self, wire, index, connections, per_second):
        self.wire, self.index = wire, index
        self.connections, self.per_second = connections, per_second
        self.client = f"198.18.{index}.0"
        self.server = f"198.19.{index}.0"

    def open(self, port):
        for n in range(self.connections):
            self.wire.connect(
                (self.index, n),
                *(address(self.client, n), address(self.server, n)),
                service=port,
                speaks=self.protocol,
            )

    def name(self, n):
        return self.index, n % self.connections

    def close(self):
        for n in range(self.connections):
            self.wire.close((self.index, n))
