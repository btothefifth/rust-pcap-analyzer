"""TShark as a second reader of what a real recorder wrote.

Nobody has a list of what the devices of a real network said. So the beginning of a few files,
spread over the run, is read by another decoder that shares nothing with this one, and each
message and point is held against the rows of the workspace. It is a sample, and no truth: where
the two differ, one of them is wrong. TShark sees one file and nothing of those around it, so what
crosses an edge of it, or a gap, is counted as not compared. If that is more than a small part, or
a file could not be read, the two have not been compared, whatever the rest says."""

import collections
import shutil
import subprocess
from typing import NamedTuple

from scripts import tshark_points
from scripts.recorder_book import UNTIMED
from scripts.recorder_messages import SHOWN, gather
from scripts.recorder_rows import RELATIONS

# How many files of a run, how many packets of each, and the most seconds for one.
FILES, PACKETS, SECONDS = 5, 5000, 300
# How much of what TShark can show must have been compared, of the messages and of the points of
# each protocol.
ENOUGH = 0.9
# How long before a packet its message, or the request of its message, can have begun.
BEFORE = 10 * 10**9
NAMES = dict(modbus="mbtcp", dnp3="dnp3", iec104="iec60870_104")
LAYERS = "frame ip ipv6 tcp mbtcp modbus dnp3 iec60870_104 iec60870_asdu"
# After one of these TShark can begin to read in the middle of a message.
_GAPS = {"tcp.analysis.lost_segment", "tcp.analysis.out_of_order"}
# A packet that was sent again. TShark can show its messages twice, or not at all.
_AGAIN = {
    "tcp.analysis." + name
    for name in ("retransmission", "fast_retransmission", "spurious_retransmission")
}


def installed():
    return shutil.which("tshark") is not None


def sample(places):
    """A few of the files, from the first one to the last one."""
    places = sorted(places)
    if len(places) <= FILES:
        return set(places)
    return {places[n * (len(places) - 1) // (FILES - 1)] for n in range(FILES)}


class Way(NamedTuple):
    """One direction of a connection in one file."""

    protocol: str
    source: tuple
    destination: tuple


class Message(NamedTuple):
    way: Way
    # When its first packet was sent, and the numbers of all that it can be in.
    time: int
    frames: tuple
    # What it says of itself, and of each point. A row of the workspace has these too.
    head: dict
    points: list
    # Whether TShark has the beginning of the message, or the request that a reply needs.
    whole: bool


def _fields(tree):
    """The first of each field."""
    found = {}
    for field in tree.iter("field"):
        found.setdefault(field.get("name"), field.get("show"))
    return found


def _shown(packet, name):
    return [int(f.get("show")) for f in packet.iter("field") if f.get("name") == name]


def _time(text):
    seconds, _, fraction = text.partition(".")
    return int(seconds) * 10**9 + int(fraction.ljust(9, "0")[:9])


def _span(said):
    """The first of the registers or coils that a request names, and how many."""
    if "modbus.read_reference_num" in said:
        return [int(said["modbus.read_reference_num"]), int(said["modbus.read_word_cnt"])]
    count = said.get("modbus.word_cnt") or said.get("modbus.bit_cnt") or 1
    return [int(said["modbus.reference_num"]), int(count)]


def _values(said, tree, asking):
    """The registers and coils, with None for a number that TShark does not show."""
    function = int(said["modbus.func_code"])
    found = []
    for field in tree:
        each = _fields(field)
        if "modbus.regval_uint16" in each:
            number = each.get("modbus.regnum16")
            found.append((number and int(number), each["modbus.regval_uint16"]))
        elif "modbus.bitval" in each:
            found.append((int(each["modbus.bitnum"]), str(int(each["modbus.bitval"] == "True"))))
    if not found and function in (5, 23) and "modbus.data" in said:
        raw = bytes.fromhex(said["modbus.data"].replace(":", ""))
        words = [int.from_bytes(raw[n : n + 2], "big") for n in range(0, len(raw), 2)]
        begin = int(said[f"modbus.{'write_' * (function == 23)}reference_num"]) if asking else None
        found = [
            (begin and begin + n, str(word // 0xFF00 if function == 5 else word))
            for n, word in enumerate(words)
        ]
    return found


def _modbus(link, tree, asking):
    said, about = _fields(tree), _fields(link)
    refused = said["modbus.exception"] == "True"
    head = dict(
        unit=int(about["mbtcp.unit_id"]),
        transaction=int(about["mbtcp.trans_id"]),
        function=int(said["modbus.func_code"]),
        exception=int(said["modbus.exception_code"]) if refused else None,
    )
    if head["function"] not in (3, 4, 5, 6, 15, 16, 23):
        # The search does not say which bits or files these are about.
        return head, [], asking or "modbus.request_frame" in said
    if asking:
        head["span"] = _span(said)
    # A reply repeats what was written, and the rows have that once.
    told = (asking or head["function"] in (3, 4, 23)) and not refused
    return (
        head,
        _values(said, tree, asking) if told else [],
        asking or "modbus.request_frame" in said,
    )


def _dnp3(tree):
    said = _fields(tree)
    if "dnp3.al.func" not in said:
        return None
    asking = said["dnp3.ctl.dir"] == "True"
    ends = int(said["dnp3.dst"]), int(said["dnp3.src"])
    head = dict(
        zip(("station", "partner"), ends if asking else ends[::-1], strict=True),
        function=int(said["dnp3.al.func"]),
        sequence=int(said["dnp3.al.seq"]),
        iin=None,
    )
    if "dnp3.al.iin" in said:
        # TShark writes the first of the two octets as the high one.
        head["iin"] = int.from_bytes(int(said["dnp3.al.iin"], 16).to_bytes(2, "big"), "little")
    points = [
        # A time without a number of its own has 0 there.
        point | dict(point=None) if point["type"] in ("g50v1", "g51v1") else point
        for point in tshark_points.POINTS["dnp3"][1](tree)
    ]
    return head, points, said["dnp3.al.fir"] == "True"


def _iec104(link, tree):
    said = _fields(link)
    if "iec60870_104.utype" in said:
        control = int(said["iec60870_104.utype"], 16) << 2 | 3
        return dict(function=control), [], True
    if tree is None or "iec60870_104.tx" not in said:
        return None
    about = _fields(tree)
    head = dict(
        station=int(about["iec60870_asdu.addr"]),
        partner=int(about["iec60870_asdu.oa"]),
        function=int(about["iec60870_asdu.causetx"]),
        sequence=int(said["iec60870_104.tx"]),
    )
    return head, list(tshark_points.POINTS["iec104"][1](tree)), True


class Packets:
    """The messages of one file as TShark shows them, and what it knows of each direction."""

    def __init__(self, ports):
        self.ports = ports
        self.times, self.messages = {}, []
        # When TShark can have lost its place in each direction: at a gap, and at the first packet
        # with a payload of one that does not begin in this file. The numbers of the packets that
        # were sent again.
        self.gaps, self.begun = collections.defaultdict(list), set()
        self.again = set()

    def add(self, packet):
        ends = way = None
        layers = [tree for tree in packet if tree.tag == "proto"]
        frame = None
        for n, tree in enumerate(layers):
            name = tree.get("name")
            if name == "frame":
                said = _fields(tree)
                frame = int(said["frame.number"])
                self.times[frame] = _time(said["frame.time_epoch"])
            elif name in ("ip", "ipv6"):
                said = _fields(tree)
                ends = said[name + ".src"], said[name + ".dst"]
            elif name == "tcp" and ends:
                way = self._segment(frame, ends, tree, packet)
            elif way and name == NAMES[way.protocol]:
                after = layers[n + 1] if n + 1 < len(layers) else None
                self._message(frame, way, packet, tree, after)

    def _segment(self, frame, ends, tree, packet):
        said = _fields(tree)
        ports = int(said["tcp.srcport"]), int(said["tcp.dstport"])
        protocol = self.ports.get(ports[1]) or self.ports.get(ports[0])
        if protocol is None:
            return None
        way = Way(protocol, *zip(ends, ports, strict=True))
        if said.get("tcp.flags.syn") == "True":
            self.begun.add(way)
        elif said["tcp.len"] != "0" and way not in self.begun:
            self.begun.add(way)
            self.gaps[way].append(self.times[frame])
        if _GAPS & said.keys():
            self.gaps[way].append(self.times[frame])
        if _AGAIN & said.keys():
            self.again.add(frame)
        # Only the first message of a packet can have begun before it.
        self.before = [n for n in _shown(packet, "tcp.segment") if n != frame]
        return way

    def _message(self, frame, way, packet, tree, after):
        asking = way.destination[1] in self.ports
        if way.protocol == "modbus":
            shown = after is not None and after.get("name") == "modbus"
            found = _modbus(tree, after, asking) if shown else None
        elif way.protocol == "dnp3":
            found = _dnp3(tree)
        else:
            shown = after is not None and after.get("name") == "iec60870_asdu"
            found = _iec104(tree, after if shown else None)
        frames, self.before = {frame, *self.before}, []
        if found is None:
            return
        frames |= set(_shown(tree, "dnp3.al.fragment"))
        head, points, whole = found
        times = [self.times[n] for n in frames if n in self.times]
        frames = tuple(sorted(frames))
        self.messages.append(Message(way, min(times), frames, head, points, whole))


class Rows:
    """What the workspace has of the same packets."""

    def __init__(self, search, ports, place, start, end):
        self.messages = collections.defaultdict(list)
        # By the place of their value, for each kind of point and its number.
        self.points = collections.defaultdict(list)
        self.count = 0
        for port, protocol in ports.items():
            rows = {
                name: search.rows(name, start - BEFORE, end, port=port)
                for name in RELATIONS[protocol]
            }
            if protocol == "modbus":
                self._modbus(rows, place)
            else:
                self._points(protocol, rows["points"], place)

    def _modbus(self, rows, place):
        sessions = collections.defaultdict(lambda: dict(exchanges=[], items=[]))
        for name, found in rows.items():
            for row in found:
                sessions[row["session"]][name].append(row)
        for each in sessions.values():
            if not each["exchanges"]:
                continue
            row = each["exchanges"][0]
            client = row["client"]["address"], row["client"]["port"]
            for (source, time, _), one in gather("modbus", each, client).items():
                points = [found[0] for _, found in sorted(one.points.items())]
                asking = source == client
                heads = [_modbus_head(row, asking) for row in (*one.exchanges, *points)]
                self.messages["modbus", source, time].append((heads, points))

    def _points(self, protocol, rows, place):
        seen = {}
        for row in rows:
            source = row["source"]["address"], row["source"]["port"]
            time = int(row["time_ns"])
            if (key := (source, time, row["offset"])) not in seen:
                seen[key] = []
                self.messages[protocol, source, time].append((seen[key], []))
            seen[key].append(row)
            if row["item"] == "point":
                key = protocol, source, place(row), row["type"], row["point"]
                self.points[key].append(row)


def _modbus_head(row, asking):
    """What a row says of the request or of the reply, in the words of `_modbus`."""
    head = dict(
        unit=row["unit_id"], transaction=row["transaction_id"], function=row["source_function"]
    )
    head["exception"] = None if asking else row["exception_code"]
    if asking and "client" in row:
        span = row["read"] or row["write"]
        head["span"] = span and [span["start"], span["quantity"]]
    return head


class Agreement:
    """How many messages and points are the same, and what of the others is not."""

    def __init__(self, places=()):
        self.counts = collections.defaultdict(collections.Counter)
        self.differences = []
        # A place without a number is the name of a file, and no receipt may have that.
        self.numbers = {
            place: place if type(place) is int else n for n, place in enumerate(sorted(places), 1)
        }

    def add(self, protocol, what, place, name, fields=()):
        """`what` is `messages` or `points`, and `place` the file and the number of a packet."""
        self.counts[protocol, what][name] += 1
        for field in fields:
            self.counts[protocol, what][f"other_{field}"] += 1
        if name in ("agree", "not_compared", "not_shown") or len(self.differences) >= SHOWN:
            return
        told = dict(protocol=protocol, of=what, verdict=name, fields=list(fields))
        file, packet = place
        self.differences.append(told | dict(file=self.numbers.get(file), packet=packet))

    def told(self):
        found = collections.defaultdict(dict)
        for (protocol, what), counts in sorted(self.counts.items()):
            found[protocol][what] = dict(counts)
        return dict(found)

    def share(self):
        """How much of what TShark can show was compared, where that was the least."""
        shares = []
        for counts in self.counts.values():
            compared = sum(counts[name] for name in COMPARED)
            if total := compared + counts["not_compared"]:
                shares.append(compared / total)
        return min(shares, default=0)

    def verdict(self):
        """Whether the two say the same, or None if too little was compared to say so."""
        total = sum(self.counts.values(), collections.Counter())
        if total["differ"] or total["only_tshark"] or total["only_workspace"]:
            return False
        return True if total["agree"] and self.share() >= ENOUGH else None


COMPARED = "agree", "differ", "only_tshark", "only_workspace"


def _head_differs(told, heads):
    """The fields in which one of the rows of a message says something else."""
    return [
        name for name in told if any(name in head and told[name] != head[name] for head in heads)
    ]


def _values_differ(told, points):
    """Whether the values of a Modbus message, or their registers, are others."""
    if [value for _, value in told] != [str(point["value"]) for point in points]:
        return ["value"]
    # The registers of a reply are open as long as its request is, for each of the two.
    both = [(number, point["address"]) for (number, _), point in zip(told, points, strict=True)]
    return ["point"] if any(a != b for a, b in both if None not in (a, b)) else []


class Second:
    """Read the beginning of some files with TShark."""

    def __init__(self, places, ports, reader):
        self.places, self.ports, self.reader = sample(places), ports, reader
        self.version = reader.version()
        self.agreement = Agreement(places)
        self.read, self.packets, self.why = 0, 0, []

    def file(self, search, one, place):
        """Compare one file, if it is in the sample. `place` gives the file and the number of the
        packet of a row."""
        if one.place not in self.places or not one.records:
            return
        kept = one.records[:PACKETS]
        times = [record.time for record in kept if record.time != UNTIMED]
        if not times:
            return
        with one.source.open("rb") as stream:
            raw = stream.read(kept[-1].offset + kept[-1].length)
        packets = Packets(self.ports)
        ports = [f"tcp.port=={port}" for port in self.ports]
        options = ["-J", LAYERS, "-Y", " || ".join(ports)]
        for port, protocol in self.ports.items():
            options += ["-d", f"tcp.port=={port},{NAMES[protocol]}"]
        try:
            for packet in self.reader.packets(raw, *options):
                packets.add(packet)
        except (subprocess.SubprocessError, SyntaxError):
            self.why.append("tshark_failed")
            return
        self.read += 1
        self.packets += len(kept)
        rows = Rows(search, self.ports, place, min(times), max(times) + 1)
        self._compare(packets, rows, one.place, min(times), len(kept))

    def verdict(self):
        """None if a file of the sample was not read, too."""
        found = self.agreement.verdict()
        return None if found and self.read < len(self.places) else found

    def _compare(self, packets, rows, file, start, count):
        add, left = self.agreement.add, []
        # When the two said the same of a message in each direction. After that TShark has its
        # place again.
        self.agreed = collections.defaultdict(list)
        for message in packets.messages:
            left += self._message(message, rows, file)

        def lost(way, time):
            """Whether TShark can have lost its place, and has not found it again."""
            return any(
                gap <= time and not any(gap <= agreed < time for agreed in self.agreed[way])
                for gap in packets.gaps.get(way, ())
            )

        for message, what, place in left:
            loose = not message.whole or packets.again & {*message.frames}
            loose = loose or lost(message.way, message.time)
            verdict = "not_compared" if loose else "only_tshark"
            add(message.way.protocol, what, place, verdict)
        self._others(packets, rows, file, start, count, lost)

    def _message(self, message, rows, file):
        """What the workspace lacks of one message."""
        protocol, add, missing = message.way.protocol, self.agreement.add, []
        place = file, message.frames[-1]
        there = rows.messages.get((protocol, message.way.source, message.time), [])
        names = "function", "transaction", "sequence"

        def alike(one):
            return not {*_head_differs(message.head, one[0][:1])} & {*names}

        # A later fragment of a DNP3 message is a part of the row of the first one.
        part = protocol == "dnp3" and not message.whole
        found = next(filter(alike, there), there[0] if there else None)
        if part:
            pass
        elif found is None:
            missing.append((message, "messages", place))
        else:
            there.remove(found)
            heads, points = found
            fields = _head_differs(message.head, heads)
            if protocol == "modbus":
                fields += _values_differ(message.points, points)
            if not fields:
                self.agreed[message.way].append(message.time)
            add(protocol, "messages", place, "differ" if fields else "agree", fields)
        if protocol == "modbus":
            return missing
        base = None
        for told in message.points:
            if told["type"] == "g51v1" and told["time"]:
                base = tshark_points.milliseconds(told["time"])
            keys = (
                (protocol, message.way.source, (file, n), told["type"], told["point"])
                for n in message.frames
            )
            same = next((rows.points[key] for key in keys if rows.points.get(key)), None)
            if same is None:
                missing.append((message, "points", place))
                continue
            fields = tshark_points.differences(same.pop(0), told, base)
            add(protocol, "points", place, "differ" if fields else "agree", fields)
        return missing

    def _others(self, packets, rows, file, start, count, lost):
        """What only the workspace has."""
        add = self.agreement.add
        latest, ways = {}, {(way.protocol, way.source): way for way in packets.gaps}
        for message in packets.messages:
            key = message.way.protocol, message.way.source
            latest[key] = max(latest.get(key, 0), message.time)
        again = {packets.times[n] for n in packets.again}

        def loose(protocol, source, time):
            # The last message in a direction can end in the next file.
            edge = time < start or time > latest.get((protocol, source), 0)
            way = ways.get((protocol, source))
            return edge or time in again or way is not None and lost(way, time)

        for (protocol, source, time), heads in rows.messages.items():
            for _ in heads if time >= start else ():
                verdict = "not_compared" if loose(protocol, source, time) else "only_workspace"
                add(protocol, "messages", (file, None), verdict)
        for (protocol, source, (there, n), kind, _), found in rows.points.items():
            if there != file or n > count:
                continue
            for row in found:
                verdict = "only_workspace"
                if kind in tshark_points.UNSHOWN or row["operation"] == "read":
                    # TShark names no single point that a request asks for.
                    verdict = "not_shown"
                elif loose(protocol, source, int(row["time_ns"])):
                    verdict = "not_compared"
                add(protocol, "points", (file, n), verdict)

    def told(self):
        return dict(
            reader=self.version,
            sample=True,
            files=self.read,
            packets=self.packets,
            of_files=len(self.places),
            most_packets_of_a_file=PACKETS,
            share_compared=round(self.agreement.share(), 3),
            least_share=ENOUGH,
            compared=self.agreement.told(),
            differences=self.agreement.differences,
            why=sorted(set(self.why)),
        )
