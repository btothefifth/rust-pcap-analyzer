"""The packets with data that the index put in no session, read from the capture itself."""

import hashlib
import mmap
import struct
import threading
from array import array
from bisect import bisect_left
from collections import OrderedDict
from ipaddress import ip_address
from typing import NamedTuple

from tools.evidence.containers import MAGICS

from . import rotation
from .common import MAX_DOC, Problem, confined, parse

# See crates/index/src/range.rs.
_PACKET = struct.Struct("<QQIIII32s")
_META = struct.Struct("<BQI32sIIIIBBq")
_NOTHING = hashlib.sha256(b"").hexdigest()
_ARP = b'"detail":"arp"'
# Nearly all of these are of protocols that have no messages for this program, such as PROFINET,
# GOOSE and IGMP, and there can be millions of them. A few are tunnels that the index did not open.
_FOREIGN = b'"detail":"unsupported_'
# The index read a TCP segment here.
_SEGMENTS = (
    "ambiguous_tcp_generation",
    "closed_generation_requires_syn",
    "conflicting_syn_for_generation",
    "sequence_outside_known_generations",
)
_VLANS = 0x8100, 0x88A8, 0x9100
_MPLS = 0x8847, 0x8848
_SNAP = b"\xaa\xaa\x03\0\0\0"  # The type of a frame that has its length there follows this.
# PPPoE and ERSPAN hold whole packets that no part of this program reads.
_UNREAD = 0x8864, 0x88BE, 0x22EB
_WIRELESS = 105, 127
DEPTH = 16
# The headers between that of IPv6 and the message.
_EXTENSIONS = 0, 43, 44, 60
# Behind these a message can be anywhere: UDP, with its tunnels, other tunnels, and more headers.
_HIDING = 4, 17, 41, 47, 51, *_EXTENSIONS
# So many packets and bytes of one file are looked at, and for so many conversations.
PACKETS, BYTES, FLOWS = 200_000, 256 << 20, 65536
# So many of the foreign packets say what the others are.
FOREIGN = 20_000
# So many divided packets are remembered while a file is read.
_FIRSTS = 4096
# So many packets stay in memory for the next search. A conversation counts like some of them.
_KEPT, _FLOW = 4 << 20, 40


class Flow(NamedTuple):
    """Data packets in one direction. An address or a port is None if the packets do not tell."""

    source: str | None
    source_port: int | None
    target: str | None
    target_port: int | None
    reason: str
    times: array  # In order.
    untimed: int

    def within(self, window):
        """How many packets are in a period, or can be, and when."""
        if not window:
            return len(self.times) + self.untimed, self.times
        # A period without an end reaches further than the numbers of an array.
        first, last = (bisect_left(self.times, end) for end in window)
        return last - first + self.untimed, self.times[first:last]


def _ethernet(kind, raw, at, end, depth, firsts):
    """What follows the type of an Ethernet frame."""
    if depth > DEPTH:
        raise ValueError
    if kind < 0x0600 and raw[at : at + 6] == _SNAP:
        (kind,) = struct.unpack_from("!H", raw, at + 6)
        at += 8
    while kind in _VLANS:
        (kind,) = struct.unpack_from("!H", raw, at + 2)
        at += 4
    if kind in _MPLS:
        while not raw[at + 2] & 1:
            at += 4
        at += 4
        if raw[at] >> 4 not in (4, 6):
            raise ValueError
        return _ip(raw, at, end, depth + 1, firsts)
    if kind in (0x0800, 0x86DD):
        return _ip(raw, at, end, depth + 1, firsts)
    if kind == 0x6558:
        (kind,) = struct.unpack_from("!H", raw, at + 12)
        return _ethernet(kind, raw, at + 14, end, depth + 1, firsts)
    if kind in _UNREAD:
        raise ValueError
    return None


def _ip(raw, at, end, depth, firsts):
    version = raw[at] >> 4
    if version == 4:
        length, whose, fragment, _, protocol = struct.unpack_from("!HHHBB", raw, at + 2)
        source, target = struct.unpack_from("!4s4s", raw, at + 12)
        begin, more, header = fragment & 0x1FFF, fragment & 0x2000, 4 * (raw[at] & 15)
        if header < 20 or length and length < header:
            raise ValueError
        end, at = at + length if length else end, at + header
        whose = whose, protocol
    elif version == 6:
        length, protocol = struct.unpack_from("!HB", raw, at + 4)
        source, target = struct.unpack_from("!16s16s", raw, at + 8)
        begin = more = whose = 0
        at += 40
        end = at + length if length else end
        while protocol in _EXTENSIONS and not begin:
            following, extra = struct.unpack_from("!BB", raw, at)
            size = 8 * (extra + 1)
            if protocol == 44:
                offset, whose = struct.unpack_from("!HI", raw, at + 2)
                begin, more, size, whose = offset >> 3, offset & 1, 8, (whose, following)
            protocol, at = following, at + size
    else:
        raise ValueError
    ends = str(ip_address(source)), str(ip_address(target))
    if not begin:
        found = _transport(protocol, raw, at, end, ends, more, depth, firsts)
        if more:
            if len(firsts) >= _FIRSTS:
                firsts.clear()
            firsts[ends, whose] = found
        return found
    if (ends, whose) in firsts:
        return firsts[ends, whose]
    if protocol == 6:
        return ends[0], None, ends[1], None
    if protocol in _HIDING:
        raise ValueError
    return None


def _transport(protocol, raw, at, end, ends, more, depth, firsts):
    """`more` says that this is only the first fragment of a packet."""
    if depth > DEPTH:
        raise ValueError
    if protocol in (4, 41):
        return _ip(raw, at, end, depth + 1, firsts)
    if protocol == 51:  # This says who sent the packet, and hides nothing of it.
        following, extra = struct.unpack_from("!BB", raw, at)
        at += 4 * (extra + 2)
        return _transport(following, raw, at, end, ends, more, depth + 1, firsts)
    if protocol == 47:
        return _gre(raw, at, end, depth, firsts)
    if protocol in _EXTENSIONS:
        raise ValueError
    if protocol not in (6, 17):
        return None
    if not more and end - at <= (20 if protocol == 6 else 8):
        return ()
    if len(raw) < at + 4:
        if protocol == 17:
            raise ValueError  # It can be a tunnel.
        return ends[0], None, ends[1], None
    ports = struct.unpack_from("!HH", raw, at)
    if protocol == 6:
        # Without the length of the header take the shortest one, so that no data is overlooked.
        # A wrong length says nothing about the data.
        header = 4 * (raw[at + 12] >> 4) if len(raw) > at + 12 else 20
        if header >= 20 and at + header == end and not more:
            return ()
    elif 4789 in ports:
        return _ethernet(0x6558, raw, at + 16, end, depth + 1, firsts)
    elif 6081 in ports:
        (options, _, kind) = struct.unpack_from("!BBH", raw, at + 8)
        return _ethernet(kind, raw, at + 16 + 4 * (options & 63), end, depth + 1, firsts)
    return ends[0], ports[0], ends[1], ports[1]


def _gre(raw, at, end, depth, firsts):
    flags, kind = struct.unpack_from("!HH", raw, at)
    point = kind == 0x880B and flags & 7 == 1
    if flags & ~(0xB087 if point else 0xB000):
        raise ValueError
    at += 4 + 4 * (flags >> 15) + 4 * (flags >> 13 & 1) + 4 * (flags >> 12 & 1)
    if kind != 0x880B:
        return _ethernet(kind, raw, at, end, depth + 1, firsts)
    # PPP, which is encrypted nearly always, and then its number is another one.
    at += 4 * (flags >> 7 & 1)
    if at >= end:
        return ()
    if raw[at : at + 2] == b"\xff\x03":
        at += 2
    size = 1 if raw[at] & 1 else 2
    kind = {0x21: 0x0800, 0x57: 0x86DD}.get(int.from_bytes(raw[at : at + size], "big"))
    return kind and _ethernet(kind, raw, at + size, end, depth + 1, firsts)


def conversation(link, raw, size, firsts):
    """The ends of a packet with data over TCP or UDP, inside of all tunnels. Nothing if it has no
    data, and None if it is something else. A ValueError, an IndexError or a struct.error says
    that too little of it is there to tell. Of a divided packet only the first fragment says what
    it is. `firsts` keeps that for the others."""
    if link in (1, 113, 276):
        at = {1: 14, 113: 16, 276: 20}[link]
        (kind,) = struct.unpack_from("!H", raw, 0 if link == 276 else at - 2)
        return _ethernet(kind, raw, at, size, 0, firsts)
    if link in (0, 108):
        return _ip(raw, 4, size, 0, firsts)
    if link in (12, 14, 101, 228, 229):
        return _ip(raw, 0, size, 0, firsts)
    raise ValueError


def _time(order, raw, info):
    """When a packet was recorded, if that is a whole number of nanoseconds, and how long it was."""
    _, _, _, _, _, _, _, _, kind, exponent, base = info
    if len(raw) == 16:
        seconds, fraction, _, size = struct.unpack(order + "IIII", raw)
        ticks = seconds * (10 if kind == 1 else 2) ** exponent + fraction
    elif len(raw) == 28:
        high, low, _, size = struct.unpack_from(order + "IIII", raw, 12)
        ticks = (high << 32) + low
    else:
        return None, struct.unpack_from(order + "I", raw, 8)[0]
    time, part = divmod(ticks * 10**9, (10 if kind == 1 else 2) ** exponent)
    time += base * 10**9
    return None if part or not -(2**63) <= time < 2**63 else time, size


class _Capture:
    """Single packets of a capture file by their number, checked against its sealed index."""

    def __init__(self, index, stream, check):
        self.index, self.stream = index, stream
        trailer, self.count = struct.unpack_from("<QQ", index, len(index) - 48)
        container, blocks = struct.unpack_from("<BI", index, trailer)
        self.blocks = [
            _META.unpack_from(index, trailer + 5 + n * _META.size) for n in range(blocks)
        ]
        self.orders = []
        for n, (kind, begin, length, checksum, *_) in enumerate(self.blocks):
            if not n % 256:
                check()
            raw = self._read(begin, length, checksum)
            if container == 1:
                order, _ = MAGICS[raw[:4]]
            elif kind == 2:  # A section, and what follows is in its byte order.
                order = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}[raw[8:12]]
            self.orders.append(order)

    def _read(self, at, size, checksum):
        self.stream.seek(at)
        raw = self.stream.read(size)
        if hashlib.sha256(raw).digest() != checksum:
            raise ValueError
        return raw

    def _entry(self, frame):
        if not 1 <= frame <= self.count:
            raise ValueError
        return _PACKET.unpack_from(self.index, 10 + (frame - 1) * _PACKET.size)

    def length(self, frame):
        return self._entry(frame)[2]

    def packet(self, frame):
        _, start, length, data, block, _, checksum = self._entry(frame)
        info, order = self.blocks[block], self.orders[block]
        raw = self._read(start, length, checksum)
        time, size = _time(order, raw[:data], info)
        captured = struct.unpack_from(order + "I", raw, data - 8)[0]
        if data == 12:
            captured = min(info[7] or size, size)
        return info[6], raw[data : data + captured], time, size


def _listed(path, expected, check):
    """The packets in no session with their reasons, but no ARP, which has no message. Those of
    foreign protocols are the second list. Behind each list is how many it leaves out."""
    value = hashlib.sha256()
    found, foreign, more, others = [], [], 0, 0
    with path.open("rb") as stream:
        for n, line in enumerate(stream):
            if not n % 4096:
                check()
            value.update(line)
            if _ARP in line:
                continue
            strange = _FOREIGN in line
            if len(foreign) < FOREIGN if strange else len(found) < PACKETS:
                row = parse(line, MAX_DOC)
                (foreign if strange else found).append((int(row["frame"]), row["reason"]))
            else:
                more += not strange
                others += strange
    if value.hexdigest() != expected:
        raise ValueError
    return found, more, foreign, others


def _checksum(stream, check):
    value = hashlib.sha256()
    while part := stream.read(1 << 20):
        check()
        value.update(part)
    return value.hexdigest()


def _whose(link, raw, size, reason, foreign, firsts):
    if link in _WIRELESS and (foreign or reason == "link_frame"):
        return None  # It is encrypted, or has no message.
    try:
        ends = conversation(link, raw, size, firsts)
    except (ValueError, IndexError, struct.error):
        return (None,) * 4
    return (None,) * 4 if ends is None and reason in _SEGMENTS else ends


def _flows(run, source, lines, index, check):
    """The conversations of a file outside of its sessions, and how many packets nobody read."""
    listed, unread, foreign, others = _listed(run / "unassigned-frames.ndjson", lines, check)
    usual = len(listed)
    listed += foreign
    if not listed:
        return (), unread
    found, firsts, room = {}, {}, BYTES
    with source.open("rb") as stream, (run / "range-index.bin").open("rb") as sealed:
        if _checksum(sealed, check) != index:
            raise ValueError
        with mmap.mmap(sealed.fileno(), 0, access=mmap.ACCESS_READ) as entries:
            capture = _Capture(entries, stream, check)
            for n, (frame, reason) in enumerate(listed):
                if not n % 256:
                    check()
                room -= capture.length(frame)
                if room < 0:
                    unread += len(listed) - n
                    break
                link, raw, time, size = capture.packet(frame)
                if not (ends := _whose(link, raw, size, reason, n >= usual, firsts)):
                    continue
                if n >= usual:
                    unread, others = unread + others, 0
                key = *ends, reason
                if key not in found and len(found) >= FLOWS:
                    unread += 1
                    continue
                times, untimed = found.setdefault(key, (array("q"), []))
                (untimed if time is None else times).append(0 if time is None else time)
    return (
        tuple(
            Flow(*key, array("q", sorted(times)), len(untimed))
            for key, (times, untimed) in found.items()
        ),
        unread,
    )


class _Kept:
    """The answers for the files that were used last. They never change."""

    def __init__(self):
        self.lock, self.answers, self.size = threading.Lock(), OrderedDict(), 0

    @staticmethod
    def _weight(answer):
        return 1 + sum(_FLOW + len(flow.times) for flow in answer[0])

    def get(self, key):
        with self.lock:
            if key in self.answers:
                self.answers.move_to_end(key)
            return self.answers.get(key)

    def put(self, key, answer):
        with self.lock:
            if key not in self.answers:
                self.answers[key] = answer
                self.size += self._weight(answer)
            while self.size > _KEPT:
                self.size -= self._weight(self.answers.popitem(last=False)[1])


kept = _Kept()


def of(data, member, check=lambda: None):
    """The conversations outside of the sessions of one file of an input, and how many packets
    nobody read. None if the file cannot be read as it was imported."""
    run = data["runs"][str(member)]
    names = "unassigned-frames.ndjson", "range-index.bin"
    try:
        lines, index = (data["dependencies"][f"{run}/{name}"] for name in names)
        if lines == _NOTHING:
            return (), 0
        source = confined(data["directory"], f"sources/{member}.pcap")
        places = confined(data["directory"], run), source, lines, index
        # A file that somebody changed since is not the one of the answer.
        files = source, *(places[0] / name for name in names)
        key = *places, *(tuple(rotation.signature(path)) for path in files)
        answer = kept.get(key)
        if answer is None:
            answer = _flows(*places, check)
            if key[4:] != tuple(tuple(rotation.signature(path)) for path in files):
                raise ValueError
            kept.put(key, answer)
        return answer
    except Problem as problem:
        if problem.code == "import_cancelled":
            raise
    except (KeyError, ValueError, IndexError, OSError, struct.error):
        pass
    # Whoever opens the packets hears what is wrong. A search only says that it does not know.
    return None
