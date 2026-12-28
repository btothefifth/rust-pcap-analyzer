"""The packets with data that the index put in no session, read from the capture itself."""

import hashlib
import mmap
import struct
import threading
from array import array
from bisect import bisect_left
from collections import OrderedDict
from contextlib import contextmanager
from ipaddress import ip_address
from typing import NamedTuple

from tools.evidence.containers import MAGICS

from . import rotation
from .common import MAX_DOC, Problem, canonical, confined, parse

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
REASON = "unassigned_frame"
_VLANS = 0x8100, 0x88A8, 0x9100
_MPLS = 0x8847, 0x8848
# The type of a frame that has its length there follows one of these. After the last it is IPv4.
_SNAP = b"\xaa\xaa\x03\0\0\0", b"\xaa\xaa\x03\0\0\xf8"
_LLC_IP = b"\x06\x06\x03"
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
# So many divided packets are remembered while a file is read, and for so long. Then their numbers
# come again, and no station waits longer for the rest of one.
_FIRSTS, _TOGETHER = 4096, 60 * 10**9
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


class Firsts(dict):
    """What the first fragment of a divided packet told, for the other ones. This is no proof: the
    next packet can have the same number. It also has the place of the packet that is read: where
    and when it was recorded, its VLANs, and its tunnels as the index names them. Those are None
    if the index names no session after them."""

    def __init__(self):
        self.interface = self.time = 0
        self.start()

    def start(self):
        self.device, self.vlans, self.path = None, (), ()

    def enter(self, name, ends=()):
        """Go into a tunnel. Both directions of it have one name."""
        if self.path is not None:
            around = ",".join(map(str, sorted(map(ip_address, ends))))
            self.path += (f"{name}@{around}" if ends else name,)

    def tell(self, whole, ends):
        if len(self) >= _FIRSTS:
            self.clear()
        self[self.interface, whole] = self.time, ends

    def told(self, whole):
        """The ends of this packet in a list, if its first fragment is known."""
        time, ends = self.get((self.interface, whole), (None, None))
        near = None not in (time, self.time) and abs(self.time - time) <= _TOGETHER
        return [ends] if near else None


class Outside(NamedTuple):
    """A packet that can have a message, by its two ends and the scope that its session would have.
    Everything that the packet does not tell is None."""

    ends: tuple
    scope: str | None


def _cut(head):
    """Whether these bytes can go on as the head of an IP packet."""
    return len(head) < 6 and any(known.startswith(head) for known in (*_SNAP, _LLC_IP))


def _ethernet(kind, raw, at, end, depth, firsts):
    """What follows the type of an Ethernet frame."""
    if depth > DEPTH:
        raise ValueError
    while True:
        if kind in _VLANS and len(firsts.vlans) < DEPTH:
            tag, kind = struct.unpack_from("!HH", raw, at)
            firsts.vlans += (tag & 0xFFF,)
            at += 4
        elif kind < 0x0600 and raw[at : at + 6] in _SNAP:
            (kind,) = struct.unpack_from("!H", raw, at + 6)
            at += 8
        elif kind < 0x0600 and raw[at : at + 3] == _LLC_IP:
            kind, at = 0x0800, at + 3
        elif kind in _VLANS or kind < 0x0600 and _cut(raw[at : at + 6]):
            raise ValueError
        else:
            break
    if kind in _MPLS:
        labels = []
        while not labels or not raw[at - 2] & 1:
            labels.append(int.from_bytes(raw[at : at + 3], "big") >> 4)
            at += 4
        if raw[at] >> 4 not in (4, 6):
            raise ValueError
        firsts.enter(f"mpls:{labels}")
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
    whole = firsts.vlans, ends, whose
    if not begin:
        # What follows only fills the frame.
        raw = raw[:end] if len(raw) > end else raw
        found = _transport(protocol, raw, at, end, ends, more, depth, firsts)
        if more:
            firsts.tell(whole, found)
        return found
    if known := firsts.told(whole):
        return known[0]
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
        firsts.path = None
        return _ip(raw, at, end, depth + 1, firsts)
    if protocol == 51:  # This says who sent the packet, and hides nothing of it.
        following, extra = struct.unpack_from("!BB", raw, at)
        at += 4 * (extra + 2)
        return _transport(following, raw, at, end, ends, more, depth + 1, firsts)
    if protocol == 47:
        return _gre(raw, at, end, ends, depth, firsts)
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
        firsts.enter(f"vxlan:{int.from_bytes(raw[at + 12 : at + 15], 'big')}", ends)
        return _ethernet(0x6558, raw, at + 16, end, depth + 1, firsts)
    elif 6081 in ports:
        (options, _, kind) = struct.unpack_from("!BBH", raw, at + 8)
        firsts.enter(f"geneve:{int.from_bytes(raw[at + 12 : at + 15], 'big')}", ends)
        return _ethernet(kind, raw, at + 16 + 4 * (options & 63), end, depth + 1, firsts)
    return ends[0], ports[0], ends[1], ports[1]


def _gre(raw, at, end, ends, depth, firsts):
    flags, kind = struct.unpack_from("!HH", raw, at)
    point = kind == 0x880B and flags & 7 == 1
    if flags & ~(0xB087 if point else 0xB000):
        raise ValueError
    at += 4 + 4 * (flags >> 15)
    key = struct.unpack_from("!I", raw, at)[0] if flags & 0x2000 else None
    at += 4 * (flags >> 13 & 1) + 4 * (flags >> 12 & 1)
    if kind != 0x880B:
        firsts.enter("gre:None" if key is None else f"gre:Some({key})", ends)
        return _ethernet(kind, raw, at, end, depth + 1, firsts)
    # PPP, which is encrypted nearly always, and then its number is another one.
    firsts.path = None
    at += 4 * (flags >> 7 & 1)
    if at >= end:
        return ()
    if raw[at : at + 2] == b"\xff\x03":
        at += 2
    size = 1 if raw[at] & 1 else 2
    kind = {0x21: 0x0800, 0x57: 0x86DD}.get(int.from_bytes(raw[at : at + size], "big"))
    return kind and _ethernet(kind, raw, at + size, end, depth + 1, firsts)


def _over_the_air(link, raw):
    """Where the data of a Wi-Fi frame begins. None if it has none, or if it is encrypted."""
    (at,) = struct.unpack_from("<H", raw, 2) if link == 127 else (0,)
    (control,) = struct.unpack_from("<H", raw, at)
    if control & 0x4F != 0x08 or control & 0x4000:
        return None
    begin = at + (30 if control & 0x0300 == 0x0300 else 24)
    divided = control & 0x0400 or raw[at + 22] & 15
    several = control & 0x80 and raw[begin] & 0x80
    if divided or several:
        raise ValueError
    mesh = control & 0x80 and control & 0x0200 and raw[begin + 1] & 1
    if control & 0x80:
        begin += 6 if control & 0x8000 else 2
    heads = _SNAP[0][:3], _LLC_IP
    if raw[begin : begin + 3] in heads:
        return begin
    if mesh:
        raise ValueError  # More addresses can follow.
    # Some devices fill the header up to a multiple of four bytes.
    filled = (begin - at) % 4 and raw[begin + 2 : begin + 5] in heads
    return begin + 2 if filled else begin


def conversation(link, raw, size, firsts):
    """The ends of a packet with data over TCP or UDP, inside of all tunnels. Nothing if it has no
    data, and None if it is something else. A ValueError, an IndexError or a struct.error says
    that too little of it is there to tell. Of a divided packet only the first fragment says what
    it is. `firsts` keeps that for the others."""
    firsts.start()
    if link in (1, 113, 276):
        at = {1: 14, 113: 16, 276: 20}[link]
        (kind,) = struct.unpack_from("!H", raw, 0 if link == 276 else at - 2)
        if link == 276:  # The computer records all its devices, and gives each a number.
            (firsts.device,) = struct.unpack_from("!I", raw, 4)
        return _ethernet(kind, raw, at, size, 0, firsts)
    if link in (0, 108):
        return _ip(raw, 4, size, 0, firsts)
    if link in (12, 14, 101, 228, 229):
        return _ip(raw, 0, size, 0, firsts)
    if link in _WIRELESS:
        at = _over_the_air(link, raw)
        firsts.path = None  # The index has the number of the station here.
        return None if at is None else _ethernet(0, raw, at, size, 0, firsts)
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
        return info[6], raw[data : data + captured], time, size, block

    def interface(self, block):
        """The section and the number of an interface in this file."""
        return self.blocks[block][4:6]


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


def _whose(packet, reason, firsts):
    link, raw, firsts.time, size, firsts.interface = packet
    try:
        ends = conversation(link, raw, size, firsts)
    except (ValueError, IndexError, struct.error):
        return (None,) * 4
    return (None,) * 4 if ends is None and reason in _SEGMENTS else ends


@contextmanager
def _opened(run, source, index, check):
    with source.open("rb") as stream, (run / "range-index.bin").open("rb") as sealed:
        if _checksum(sealed, check) != index:
            raise ValueError
        with mmap.mmap(sealed.fileno(), 0, access=mmap.ACCESS_READ) as entries:
            yield _Capture(entries, stream, check)


def _flows(run, source, lines, index, check):
    """The conversations of a file outside of its sessions, and how many packets nobody read."""
    listed, unread, foreign, others = _listed(run / "unassigned-frames.ndjson", lines, check)
    usual = len(listed)
    listed += foreign
    if not listed:
        return (), unread
    found, firsts, room = {}, Firsts(), BYTES
    with _opened(run, source, index, check) as capture:
        for n, (frame, reason) in enumerate(listed):
            if not n % 256:
                check()
            room -= capture.length(frame)
            if room < 0:
                unread += len(listed) - n
                break
            if not (ends := _whose(capture.packet(frame), reason, firsts)):
                continue
            time = firsts.time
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


def _places(data, member):
    """Where the packets of a file are, and the checksums of what lists them. Nothing if every
    packet of it has a session."""
    run = data["runs"][str(member)]
    names = "unassigned-frames.ndjson", "range-index.bin"
    lines, index = (data["dependencies"][f"{run}/{name}"] for name in names)
    if lines == _NOTHING:
        return None
    source = confined(data["directory"], f"sources/{member}.pcap")
    return confined(data["directory"], run), source, lines, index


@contextmanager
def _damaged(check):
    """Go on after this if a file is not the one that was imported. Whoever opens its packets
    hears what is wrong. Here it only matters that nobody knows what is in them. What `check`
    raises has nothing to do with the file."""
    raised = []

    def checked():
        try:
            check()
        except Problem as problem:
            raised.append(problem)
            raise

    try:
        yield checked
    except (Problem, KeyError, ValueError, IndexError, OSError, struct.error) as problem:
        if problem in raised:
            raise


def _signs(run, source, *_):
    """What changes with a file that somebody writes to."""
    files = source, *(run / name for name in ("unassigned-frames.ndjson", "range-index.bin"))
    return tuple(tuple(rotation.signature(path)) for path in files)


def of(data, member, check=lambda: None):
    """The conversations outside of the sessions of one file of an input, and how many packets
    nobody read. None if the file cannot be read as it was imported."""
    with _damaged(check) as checked:
        if not (places := _places(data, member)):
            return (), 0
        # A file that somebody changed since is not the one of the answer.
        key = places, _signs(*places)
        answer = kept.get(key)
        if answer is None:
            answer = _flows(*places, checked)
            if key[1] != _signs(*places):
                raise ValueError
            kept.put(key, answer)
        return answer
    return None


def _scopes(data, member):
    """What gives the scope of a packet that was read, as text. Interfaces and lines are those
    that the operator declared."""
    declared = data.get("declared") or dict(header={}, members=[])
    lines = declared["header"].get("lines", ())
    logical = {
        (row["section"], row["interface"]): row["logical"]
        for one in declared["members"]
        if one["sequence"] == member
        for row in one["mappings"]
    }

    def scope(place, firsts):
        interface, vlans = logical.get(place, place[1]), list(firsts.vlans)
        for line in lines:
            if interface not in line["sides"]:
                continue
            side = line["sides"].index(interface)
            mine = [pair[0] for pair in line["vlans"] if pair[side] == vlans]
            # A network of the other side only is not known here.
            if mine or all(pair[1 - side] != vlans for pair in line["vlans"]):
                interface, vlans = line["id"], *(mine or [vlans])
        path = list(firsts.path)
        device = firsts.device
        return canonical(
            dict(interface=interface, link_interface=device, vlans=vlans, tunnel_path=path)
        ).decode()

    return scope


def packets(data, member, rows, check):
    """Which packets outside of the sessions of a file can have a message, by their number. `rows`
    are all of them, as the index lists them. This looks at each one, so it takes longer than a
    search may. None if the file cannot be read as it was imported."""
    with _damaged(check) as checked:
        if not rows:
            return {}
        run, source, _, index = _places(data, member)
        found, same, firsts, scope = {}, {}, Firsts(), _scopes(data, member)
        with _opened(run, source, index, checked) as capture:
            for n, (frame, row) in enumerate(rows.items()):
                if not n % 256:
                    checked()
                if row["detail"] == "arp":
                    continue
                # A fragment speaks for itself here, whatever others of the same number say.
                firsts.clear()
                if ends := _whose(capture.packet(frame), row["reason"], firsts):
                    # Without the addresses it can be in a tunnel.
                    known = firsts.path is not None and ends[0] is not None
                    place = scope(capture.interface(firsts.interface), firsts) if known else None
                    packet = Outside((ends[:2], ends[2:]), place)
                    found[frame] = same.setdefault(packet, packet)
        return found
    return None
