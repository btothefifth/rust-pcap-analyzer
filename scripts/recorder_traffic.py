"""Synthetic traffic in real time, written as a recorder writes it: one finished file after
the other. Nothing is captured, and all addresses are for documentation or benchmarks."""

import hashlib
import json
import os
import resource
import struct
import time
from heapq import merge
from ipaddress import ip_address
from itertools import count

from scripts import fixture_builder as build
from tools.tests.captures import ACK, SECOND, Plant

MODBUS, DNP3 = 502, 20000
GRE = 47
# The recorder deletes the oldest file when it has this many.
RING = 256
# The follower goes on without a missing file after so many later ones.
GIVE_UP = 4


class Wire(Plant):
    """What a mirror port sends: perhaps inside a tunnel, and split if it is then too long."""

    def __init__(self, *, vlans=(), tunnel=False, split_bytes=None):
        super().__init__(vlans=vlans)
        self.tunnel, self.split = tunnel, split_bytes
        self.numbers = count(1)

    def frame(self, raw, **options):
        if not self.tunnel:
            return super().frame(raw, **options)
        payload = struct.pack("!HH", 0, build.ETHERTYPE_IPV4) + raw[14 + 4 * len(self.vlans) :]
        tags = raw[12 : 14 + 4 * len(self.vlans)]
        step = self.split // 8 * 8 if self.split else len(payload)
        number = next(self.numbers) & 0xFFFF
        ends = [ip_address(a).packed for a in ("198.51.100.1", "198.51.100.2")]
        for at in range(0, len(payload), step):
            more = 0x2000 if at + step < len(payload) else 0
            packet = build.ipv4(
                payload[at : at + step], GRE, *ends, identification=number, fragment=more | at // 8
            )
            super().frame(build.ETHERNET_ADDRESSES + tags + packet, **options)


def address(network, n):
    return str(ip_address(network) + 1 + n)


class Stream:
    """Connections that take turns. `take` says what happens at one moment."""

    def __init__(self, wire, index, connections, per_second):
        self.wire, self.index = wire, index
        self.connections, self.per_second = connections, per_second
        self.client = f"198.18.{index}.0"
        self.server = f"198.19.{index}.0"

    def open(self, port):
        for n in range(self.connections):
            self.wire.connect(
                (self.index, n), address(self.client, n), address(self.server, n), service=port
            )

    def name(self, n):
        return self.index, n % self.connections

    def close(self):
        for n in range(self.connections):
            self.wire.close((self.index, n))


class Modbus(Stream):
    """Read four registers. The client acknowledges each response. `asked` says what was sent,
    for a comparison with what is found later."""

    def __init__(self, *arguments):
        super().__init__(*arguments)
        self.asked = []

    def start(self):
        self.open(MODBUS)

    def take(self, n):
        values = [(n + k) & 0xFFFF for k in range(4)]
        turn = n // self.connections
        first, tid = 100 + turn % 50, turn & 0xFFFF
        before = len(self.wire.records)
        self.wire.read(self.name(n), first, *values, tid=tid)
        request, response = (record[0] for record in self.wire.records[before:])
        ends = [end for pair in self.wire.connections[self.name(n)]["ends"] for end in pair]
        self.asked.append([request, response, *ends, 1, tid, 3, first, values])
        self.wire.send(self.name(n), 0, flags=ACK)


class Dnp3(Stream):
    """Ask for everything and get four analog values. The sequence number has 16 values."""

    def start(self):
        self.open(DNP3)

    def take(self, n):
        sequence = 0xC0 | n // self.connections % 16
        ask = bytes((sequence, sequence, 1)) + bytes.fromhex("3c02063c03063c04063c0106")
        values = b"".join(struct.pack("<BH", 1, (n + k) & 0x7FFF) for k in range(4))
        answer = bytes((sequence, sequence, 0x81, 0, 0)) + bytes.fromhex("1e02000003") + values
        self.wire.send(self.name(n), 0, build.dnp3_frame(ask, 1, 10, 0xC4))
        self.wire.send(self.name(n), 1, build.dnp3_frame(answer, 10, 1, 0x44))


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
        client, port = address(self.client, n % self.connections), 20000 + n % 40000
        name = self.index, "short"
        self.wire.connect(name, client, address(self.server, n % 20), port=port, service=8080)
        self.wire.send(name, 0, b"GET /status HTTP/1.1\r\nHost: example\r\n\r\n")
        self.wire.send(name, 1, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        self.wire.close(name)
        del self.wire.connections[name]

    def close(self):
        pass


KINDS = dict(modbus=Modbus, dnp3=Dnp3, bulk=Bulk, short=Short)


class Traffic:
    def __init__(self, profile, factor, begin):
        self.wire = Wire(
            **{k: profile[k] for k in ("vlans", "tunnel", "split_bytes") if k in profile}
        )
        self.begin = self.wire.now = begin
        self.streams = [
            KINDS[spec["kind"]](self.wire, i, spec["connections"], factor * spec["per_second"])
            for i, spec in enumerate(profile["traffic"])
        ]
        self.taken = [0] * len(self.streams)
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
        wire.records = records[cut:]
        return raw, cut

    def polls(self):
        """The polls since the last call."""
        found = []
        for stream in self.streams:
            if isinstance(stream, Modbus):
                found += stream.asked
                stream.asked = []
        return found


def polls_of(receipt):
    return receipt.with_name("polls.jsonl")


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
    moment at which it got its name on the clock that all processes share. The file next to it
    has a line for each poll. Nothing in them comes from the programs that are checked."""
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

    with receipt.open("w") as out, polls_of(receipt).open("w") as polls:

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
            for poll in traffic.polls():
                polls.write(json.dumps(poll) + "\n")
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
