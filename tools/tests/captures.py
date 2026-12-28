"""Small Modbus captures built in memory, for tests which need a particular history.

The bytes come from scripts/fixture_builder.py and never from the analyzer. Times are Unix
nanoseconds; every packet moves the clock on by one millisecond.
"""

import shutil
import struct
import tempfile
from ipaddress import ip_address
from pathlib import Path

from scripts import fixture_builder as build
from scripts import make_fixtures as pcapng
from tools.desktop.investigation.common import canonical
from tools.desktop.workspace import Workspace
from tools.tests.native import binary

SECOND = 10**9
START = 1_700_000_000 * SECOND
CLIENT = "192.0.2.1"
SERVER = "192.0.2.2"
SYN, SYN_ACK, ACK, DATA, FIN, RST = 2, 18, 16, 24, 17, 4
SNAPLEN = 65535


class Plant:
    """One capture. Side 0 of a connection is the client and side 1 is the server."""

    def __init__(self, *, vlans=(), start=START):
        self.vlans = tuple(vlans)
        self.now = start
        self.records = []
        self.connections = {}
        self.transactions = 0

    def at(self, seconds):
        self.now = START + round(seconds * SECOND)
        return self

    def frame(self, raw, *, snap=SNAPLEN):
        """Record one link-layer frame, keeping its first `snap` bytes."""
        self.records.append((self.now, raw[:snap], len(raw)))
        self.now += 1_000_000

    def connect(
        self,
        name,
        client=CLIENT,
        server=SERVER,
        *,
        port=None,
        service=502,
        handshake=True,
        sequence=(1000, 5000),
    ):
        port = port or 42000 + len(self.connections)
        self.connections[name] = dict(
            ends=((client, port), (server, service)), sequence=list(sequence)
        )
        if handshake:
            self.send(name, 0, flags=SYN)
            self.send(name, 1, flags=SYN_ACK)
            self.send(name, 0, flags=ACK)
        return self

    def send(self, name, side, data=b"", *, flags=DATA, lost=False, repeat=False, snap=SNAPLEN):
        """One TCP segment. `lost` advances the stream without recording the packet."""
        state = self.connections[name]
        (source, sport), (target, dport) = state["ends"][side], state["ends"][1 - side]
        sequence = state["sequence"]
        first = sequence[side] - (len(data) if repeat else 0)
        if not repeat:
            sequence[side] += len(data) + int(bool(flags & 3))
        if lost:
            self.now += 1_000_000
            return
        source, target = ip_address(source), ip_address(target)
        acknowledged = sequence[1 - side] if flags & ACK else 0
        segment = build.tcp(
            data,
            source.packed,
            target.packed,
            sport,
            dport,
            first,
            acknowledged,
            flags,
            window=8192,
        )
        if source.version == 4:
            kind = build.ETHERTYPE_IPV4
            packet = build.ipv4(segment, build.PROTOCOL_TCP, source.packed, target.packed)
        else:
            kind = 0x86DD
            packet = struct.pack("!IHBB", 6 << 28, len(segment), build.PROTOCOL_TCP, 64)
            packet += source.packed + target.packed + segment
        for tag in reversed(self.vlans):
            packet = struct.pack("!HH", tag, kind) + packet
            kind = 0x8100
        self.frame(build.ethernet(packet, kind), snap=snap)

    def exchange(self, name, request, response, *, unit=1, tid=None, lost=()):
        """A request and its response as hexadecimal PDUs. None leaves one out altogether."""
        self.transactions += 1
        tid = self.transactions if tid is None else tid
        for side, pdu in enumerate((request, response)):
            if pdu is not None:
                adu = build.modbus_adu(bytes.fromhex(pdu), tid, unit)
                self.send(name, side, adu, lost=side in lost)
        return self

    def read(self, name, address=100, *values, function=3, **options):
        words = values or (0,)
        body = "".join(f"{value:04x}" for value in words)
        return self.exchange(
            name,
            f"{function:02x}{address:04x}{len(words):04x}",
            f"{function:02x}{2 * len(words):02x}{body}",
            **options,
        )

    def write(self, name, address=100, *values, **options):
        """Function 6 for one register, function 16 for several."""
        if len(values) == 1:
            pdu = f"06{address:04x}{values[0]:04x}"
            return self.exchange(name, pdu, pdu, **options)
        head = f"10{address:04x}{len(values):04x}"
        body = "".join(f"{value:04x}" for value in values)
        return self.exchange(name, f"{head}{2 * len(values):02x}{body}", head, **options)

    def close(self, name):
        for side in (0, 1):
            self.send(name, side, flags=FIN)
        self.send(name, 0, flags=ACK)
        return self

    def pcap(self):
        return classic(self.records)


def from_client(raw):
    """Whether a frame of a Plant goes to the lower port, where the server listens."""
    at = 12
    while raw[at : at + 2] == b"\x81\x00":
        at += 4
    ip = at + 2
    ports = ip + (40 if raw[at : at + 2] == b"\x86\xdd" else 4 * (raw[ip] & 15))
    source, target = struct.unpack_from("!HH", raw, ports)
    return source > target


def halves(records):
    """What each port of a tap in the line records: all from the clients, and all to them."""
    records = list(records)
    return [[r for r in records if from_client(r[1]) == way] for way in (True, False)]


def later(records, seconds):
    """The same packets by a clock that is ahead by so much."""
    return [(time + round(seconds * SECOND), *rest) for time, *rest in records]


def marked(records, *vlans):
    """The same packets with these VLAN marks before all others."""
    marks = b"".join(b"\x81\x00" + struct.pack("!H", vlan) for vlan in vlans)
    more = len(marks)
    return [(time, raw[:12] + marks + raw[12:], size + more) for time, raw, size in records]


def classic(records, link=1):
    """A classic capture with nanosecond times."""
    out = bytearray(struct.pack("<IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, SNAPLEN, link))
    for time, raw, size in records:
        out += struct.pack("<IIII", time // SECOND, time % SECOND, len(raw), size) + raw
    return bytes(out)


def ports(**named):
    """One PCAPNG file of a recorder that listens on several ports: the records of each by the
    name of its interface, written in the order of their times."""
    out = pcapng.shb()
    for name in named:
        options = pcapng.opt(2, name.encode()) + pcapng.opt(9, b"\x09") + pcapng.opt(0, b"")
        out += pcapng.block(1, struct.pack("<HHI", 1, 0, SNAPLEN) + options)
    each = [[(record[0], n, record) for record in one] for n, one in enumerate(named.values())]
    for time, n, (_, raw, size) in sorted(sum(each, []), key=lambda row: row[:2]):
        body = struct.pack("<IIIII", n, time >> 32, time & 0xFFFFFFFF, len(raw), size)
        out += pcapng.block(6, body + pcapng.padded(raw) + pcapng.opt(0, b""))
    return out


def register(name, address, unit="psi", denominator=100):
    return dict(
        name=name,
        address=address,
        type="u16",
        word_order=["0"],
        swap_bytes_in_word=False,
        scale_numerator="1",
        scale_denominator=str(denominator),
        offset_numerator="0",
        offset_denominator="1",
        unit=unit,
    )


def register_map(*holding, server=SERVER, unit=1, identifier="pump", version="1"):
    """A map which applies at every time and at every capture point."""
    return dict(
        schema="pcap-evidence.register-model.v2",
        maps=[
            dict(
                identifier=identifier,
                version=version,
                server=dict(address=server, port=502),
                unit_id=unit,
                scope=dict(capture_point="*", interface="*", vlans="*", tunnel_path="*"),
                validity="all_time",
                holding=list(holding) or [register("setpoint", 100)],
                input=[],
            )
        ],
    )


class Site:
    """A workspace over captures, removed when the test ends."""

    def __init__(self, test, captures, *, model=None, max_bytes=512 << 20, decoders=1):
        """`captures` holds a Plant, or raw bytes, by (file name, capture point).

        Without any, the test imports and refreshes for itself.
        """
        self.root = Path(tempfile.mkdtemp())
        test.addCleanup(shutil.rmtree, self.root)
        self.sources = self.root / "captures"
        self.sources.mkdir()
        self.workspace = Workspace(
            self.root / "workspace",
            self.sources,
            binary().parent,
            max_bytes=max_bytes,
            decoders=decoders,
        )
        test.addCleanup(self.workspace.close)
        self.call = self.workspace.call
        for (name, point), capture in captures.items():
            raw = capture.pcap() if isinstance(capture, Plant) else capture
            (self.sources / name).write_bytes(raw)
            self.call("import", dict(path=name, capture_point=point))
        options = {}
        if model is not None:
            (self.sources / "map.json").write_bytes(canonical(model))
            options = dict(register_map="map.json")
        self.pin = self.call("refresh", options)["snapshot"] if captures else None

    def search(self, mode="complete", **request):
        return self.call("search-transactions", dict(dict(snapshot=self.pin, mode=mode), **request))


def open_all(call, found):
    """Open every result of a search. A search keeps only the rows, and this makes the evidence."""
    for row in found["sessions"]:
        if row["analysis_key"]:
            call("open-job", dict(snapshot=found["snapshot"], key=row["analysis_key"]))
    return found
