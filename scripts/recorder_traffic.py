"""Synthetic traffic in real time, written as a recorder writes it: one finished file after
the other. Nothing is captured, and all addresses are for documentation or benchmarks."""

import hashlib
import json
import os
import resource
import struct
import tempfile
import time
from heapq import merge
from itertools import count
from pathlib import Path

from scripts import recorder_book as book
from scripts.recorder_stations import (
    PORTS,
    Dnp3,
    Modbus,
    VariedDnp3,
    VariedIec104,
    VariedModbus,
)
from scripts.recorder_wire import Stream, Wire, address
from tools.tests.captures import ACK, SECOND

# The recorder deletes the oldest file when it has this many.
RING = 256
# The follower goes on without a missing file after so many later ones.
GIVE_UP = 4


class Bulk(Stream):
    """A file transfer in full frames, one acknowledgement for every eight."""

    BODY = bytes(range(256)) * 5 + bytes(120)

    def start(self):
        self.open(9000)

    def take(self, n):
        self.wire.send(self.name(n), 1, self.BODY)
        if n // self.connections % 8 == 7:
            self.wire.send(self.name(n), 0, flags=ACK)


class Short(Stream):
    """Each is a connection of its own: a question, an answer and the end."""

    def start(self):
        pass

    def take(self, n):
        client, port = address(self.client, n % self.connections), 21000 + n % 40000
        name = self.index, "short"
        self.wire.connect(name, client, address(self.server, n % 20), port=port, service=8080)
        self.wire.send(name, 0, b"GET /status HTTP/1.1\r\nHost: example\r\n\r\n")
        self.wire.send(name, 1, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        self.wire.close(name)

    def close(self):
        pass


def _name(text):
    return b"".join(bytes((len(word),)) + word.encode() for word in text.split(".")) + b"\0"


def _hello(kind, body):
    """One TLS record with one handshake message."""
    message = bytes((kind,)) + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(message)) + message


class Office(Stream):
    """Somebody looks up a name and opens a page, half of them encrypted. Only the beginning of
    an encrypted connection is written, without a certificate."""

    def start(self):
        pass

    def take(self, n):
        client = address(self.client, n % self.connections)
        port = 21000 + n % 40000
        question = _name(f"host{n % 20}.example") + struct.pack("!HH", 1, 1)
        ends = (client, port), (address(self.server, 200), 53)
        lookup = self.index, "lookup"
        head = struct.pack("!HHHHHH", n & 0xFFFF, 0x0100, 1, 0, 0, 0)
        self.wire.datagram(lookup, ends, 0, head + question)
        found = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes((198, 19, self.index, 1))
        head = struct.pack("!HHHHHH", n & 0xFFFF, 0x8180, 1, 1, 0, 0)
        self.wire.datagram(lookup, ends, 1, head + question + found)
        self.wire.close(lookup)

        page, service = (self.index, "page"), 443 if n % 2 else 80
        self.wire.connect(page, client, address(self.server, n % 20), port=port, service=service)
        for side, data in enumerate(self.encrypted(n) if n % 2 else self.plain(n)):
            self.wire.send(page, side, data)
        self.wire.close(page)

    def plain(self, n):
        body = b"x" * (n % 1000)
        length = str(len(body)).encode()
        return (
            f"GET /{n} HTTP/1.1\r\nHost: host{n % 20}.example\r\n\r\n".encode(),
            b"HTTP/1.1 200 OK\r\nContent-Length: " + length + b"\r\n\r\n" + body,
        )

    def encrypted(self, n):
        host = f"host{n % 20}.example".encode()
        named = struct.pack("!HBH", len(host) + 3, 0, len(host)) + host
        extensions = struct.pack("!HH", 0, len(named)) + named
        seed = hashlib.sha256(str(n).encode()).digest()
        client = b"\x03\x03" + seed + b"\0" + struct.pack("!HH", 2, 0xC02F) + b"\1\0"
        client += struct.pack("!H", len(extensions)) + extensions
        server = b"\x03\x03" + seed[::-1] + b"\0" + struct.pack("!H", 0xC02F) + b"\0"
        return _hello(1, client), _hello(2, server)

    def close(self):
        pass


KINDS = {
    "modbus": Modbus,
    "modbus-varied": VariedModbus,
    "dnp3": Dnp3,
    "dnp3-varied": VariedDnp3,
    "iec104-varied": VariedIec104,
    "bulk": Bulk,
    "short": Short,
    "office": Office,
}


def services(profile):
    """The protocol of each port of the devices in a profile."""
    protocols = {KINDS[spec["kind"]].protocol for spec in profile["traffic"]} - {None}
    return {PORTS[protocol]: protocol for protocol in sorted(protocols)}


def wire(profile):
    names = "vlans", "tunnel", "split_bytes", "segment_bytes"
    return Wire(**{name: profile[name] for name in names if name in profile})


class Traffic:
    def __init__(self, profile, factor, begin):
        self.wire = wire(profile)
        self.begin = self.wire.now = begin
        self.streams = [
            KINDS[spec["kind"]](self.wire, i, spec["connections"], factor * spec["per_second"])
            for i, spec in enumerate(profile["traffic"])
        ]
        self.taken = [0] * len(self.streams)
        self.files = 0
        for stream in self.streams:
            stream.start()

    def until(self, end, *, last=False):
        """The packets before a moment, in the order of their times."""

        def due(i, stream):
            for n in count(self.taken[i]):
                when = self.begin + SECOND + round(n * SECOND / stream.per_second)
                if when >= end:
                    return
                yield when, i, n

        wire = self.wire
        for when, i, n in merge(*(due(i, stream) for i, stream in enumerate(self.streams))):
            wire.now = when
            self.streams[i].take(n)
            self.taken[i] = n + 1
            for state in wire.connections.values() if n % 4096 == 0 else ():
                state["sequence"][:] = [value & 0xFFFFFFFF for value in state["sequence"]]
        if last:
            wire.now = end
            for stream in self.streams:
                stream.close()
        # An answer follows its question by a millisecond, so streams overlap a little.
        wire.records.sort(key=lambda record: record[0])
        records = wire.records
        cut = len(records) if last else sum(record[0] < end for record in records)
        wire.records = records[:cut]
        raw = wire.pcap()
        self.files += 1
        # What this file adds to the lists: its records, and what is complete with it.
        self.records = wire.book.file(self.files, wire.records)
        self.messages = list(wire.book.messages(last))
        self.ended = list(wire.book.ended(None if last else end))
        wire.records = records[cut:]
        return raw, cut


# So much traffic says how large the lists of a run will be. The first second has none.
TRIED = 4


def size_of_lists(profile, factor, seconds):
    """How many bytes the lists of the writer take, by those of its first seconds."""
    traffic = Traffic(profile, factor, 0)
    traffic.until(TRIED * SECOND, last=True)
    with tempfile.TemporaryDirectory() as folder:
        book.note(Path(folder), traffic.messages)
        size = sum(path.stat().st_size for path in Path(folder).iterdir())
    size += len(traffic.records) + sum(len(json.dumps(one)) for one in traffic.ended)
    return round(size * seconds / (TRIED - 1))


def book_of(receipt):
    """The folder with the lists of the writer."""
    return receipt.with_name("book")


def written(receipt):
    """What the writer says about its files and, once it is done, about itself. A file that came
    late, or once more after a damaged one, counts from when it was there and whole."""
    rows, of_writer = {}, {}
    for line in receipt.read_text().splitlines():
        row = json.loads(line)
        if "again" in row:
            rows[row["again"]]["sealed"] = row["sealed"]
        elif "files" in row:
            of_writer = row
        else:
            rows[row["file"]] = row
    return list(rows.values()), of_writer


def write(folder, receipt, profile, factor, seconds):
    """Write files until the time is over. Each line of the receipt is one file, with the
    moment at which it got its name on the clock that all processes share. The folder next to it
    has the lists of records, connections and messages. Nothing in them comes from the programs
    that are checked."""
    length = profile["file_seconds"]
    files = max(2, round(seconds / length))
    traffic = Traffic(profile, factor, time.time_ns())
    start = time.monotonic()
    waiting, sealed = [], []

    def faulty(name, n):
        every = profile.get(name)
        # Without enough later files the follower would wait for a lost one for ever.
        last = files - (GIVE_UP if name == "missing_every" else 1)
        return bool(every) and n % every == 0 and n <= last

    lists = book_of(receipt)
    lists.mkdir()
    with (
        receipt.open("w") as out,
        (lists / "connections").open("w") as connections,
    ):

        def deliver(n, raw):
            part = folder / f"{n}.part"
            with part.open("wb") as f:
                f.write(raw)
                f.flush()
                os.fsync(f.fileno())
            # Nobody can see the file before this, so no wait can be too short.
            when = time.monotonic()
            part.rename(folder / f"{n}.pcap")
            return when

        def tell(**row):
            out.write(json.dumps(row) + "\n")
            out.flush()

        for n in range(1, files + 1):
            end = traffic.begin + round(n * length * SECOND)
            before = traffic.taken[:]
            raw, packets = traffic.until(end, last=n == files)
            (lists / f"{n}.records").write_bytes(traffic.records)
            book.note(lists, traffic.messages)
            connections.writelines(json.dumps(one) + "\n" for one in traffic.ended)
            behind = time.monotonic() - start - n * length
            time.sleep(max(0, -behind))
            fault = next(
                (f for f in ("missing", "damaged", "late") if faulty(f + "_every", n)), None
            )
            when = None
            if fault == "damaged":
                deliver(n, raw[: len(raw) // 2])
            if fault in ("damaged", "late"):
                waiting.append((n + 2, n, raw))
            if fault is None:
                when = deliver(n, raw)
            taken = {}
            for spec, a, b in zip(profile["traffic"], before, traffic.taken, strict=True):
                taken[spec["kind"]] = taken.get(spec["kind"], 0) + b - a
            tell(
                file=n,
                until_ns=end,
                packets=packets,
                bytes=len(raw),
                sha256=hashlib.sha256(raw).hexdigest(),
                fault=fault,
                sealed=when,
                behind=max(0, behind),
                taken=taken,
                messages=len(traffic.messages),
                points=sum(len(message.points) for _, message in traffic.messages),
            )
            for item in [item for item in waiting if item[0] <= n or n == files]:
                waiting.remove(item)
                tell(again=item[1], sealed=deliver(*item[1:]))
            sealed.append(n)
            if len(sealed) > RING:
                (folder / f"{sealed.pop(0)}.pcap").unlink(missing_ok=True)
        used = resource.getrusage(resource.RUSAGE_SELF)
        tell(
            files=files,
            began_ns=traffic.begin,
            processor_seconds=used.ru_utime + used.ru_stime,
        )
