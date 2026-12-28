"""TShark as a second reader of what a real recorder wrote.

Nobody has a list of what the devices of a real network said. So the beginning of a few files,
spread over the run, is read by another decoder that shares nothing with this one, and each
message and point is held against the rows of the workspace. It is a sample, and no truth: where
the two differ, one of them is wrong. TShark sees one file and nothing of those around it, so what
crosses an edge of it, or comes right after a gap, is counted as not compared. If that is more than
a small part, or a file could not be read, the two have not been compared, whatever the rest says.

`UNTOLD` has the members of a row of which TShark says nothing."""

import collections
import shutil
import subprocess
from fractions import Fraction
from typing import NamedTuple

from scripts import recorder_rows, tshark_points
from scripts.recorder_book import UNTIMED
from scripts.recorder_messages import SHOWN, gather
from scripts.recorder_rows import KINDS, OPERATIONS, RELATIONS, SPACES, relation

# How many files of a run, how many packets of each, and the most seconds for one.
FILES, PACKETS, SECONDS = 5, 5000, 300
# How much of what TShark can show must have been compared, of the messages, the points and the
# directions of each protocol.
ENOUGH = 0.9
# How many messages after a gap nobody has to have twice. TShark finds its place again at the next
# packet that begins with a message.
LOOSE = 3
# How long before a packet its message, or the request of its message, can have begun.
BEFORE = 10 * 10**9
NAMES = dict(modbus="mbtcp", dnp3="dnp3", iec104="iec60870_104")
LAYERS = "frame vlan ieee8021ad ip ipv6 tcp mbtcp modbus dnp3 iec60870_104 iec60870_asdu"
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
    # What it says of itself, by the member of a row, and each point.
    head: dict
    points: list
    # Whether TShark has the beginning of the message.
    whole: bool = True
    # `request` or `response`, or None if this module does not know it.
    side: str | None = None
    # When the pieces of its first packet were sent, if that was split on the way. TShark does not
    # say which of them has the first byte of the message.
    pieces: tuple = ()


# The members of which TShark says nothing, and why.
_NAME = "A name that the program makes."
_PAIR = "It is about the pair. TShark sees one file, and has no word for how sure a pair is."
UNTOLD = dict(
    **dict.fromkeys(("id", "session", "analysis_key", "part"), _NAME),
    **dict.fromkeys(recorder_rows.UNCHECKED.keys() - {"id"}, _NAME),
    **dict.fromkeys(recorder_rows.PAIRING, _PAIR),
    first_frame="It counts the packets of the session, which can have begun in an earlier file.",
    value_type="TShark shows a text. The value is compared as the number of this type.",
    details="Only whether a command of IEC 104 selects its point is compared.",
)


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


# The functions of Modbus of which the search has values.
REGISTERS = 3, 4, 5, 6, 15, 16, 23


def _span(said, *, writes=False):
    """The first of the registers or coils that a request names, and how many."""
    both = "write" if writes else "read"
    if f"modbus.{both}_reference_num" in said:
        first, count = (said[f"modbus.{both}_{name}"] for name in ("reference_num", "word_cnt"))
    else:
        first = said["modbus.reference_num"]
        count = said.get("modbus.word_cnt") or said.get("modbus.bit_cnt") or 1
    return dict(start=int(first), quantity=int(count))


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
    function = int(said["modbus.func_code"])
    head = dict(
        unit_id=int(about["mbtcp.unit_id"]),
        transaction_id=int(about["mbtcp.trans_id"]),
        source_function=function,
    )
    if not asking:
        head["exception_code"] = int(said["modbus.exception_code"]) if refused else None
    if function not in REGISTERS:
        # The search does not say which bits or files these are about.
        return head, [], True
    head["space"] = SPACES.get(function, "holding_register")
    if asking:
        head["operation"] = OPERATIONS.get(function, "write")
        head["read"] = _span(said) if function in OPERATIONS else None
        head["write"] = None if function in (3, 4) else _span(said, writes=True)
    # A reply repeats what was written, and the rows have that once.
    told = (asking or function in OPERATIONS) and not refused
    return head, _values(said, tree, asking) if told else [], True


def _dnp3(tree):
    said = _fields(tree)
    if "dnp3.al.func" not in said:
        return None
    asking = said["dnp3.ctl.dir"] == "True"
    ends, function = (int(said["dnp3.dst"]), int(said["dnp3.src"])), int(said["dnp3.al.func"])
    head = dict(
        zip(("station", "partner"), ends if asking else ends[::-1], strict=True),
        function=function,
        sequence=int(said["dnp3.al.seq"]),
        iin=None,
        # A confirmation wants nothing, although the control center sends it.
        role="response" if function in (0, 129, 130) else "request",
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
    said, nothing = _fields(link), dict(iin=None, command_status=None)
    if "iec60870_104.utype" in said:
        control = int(said["iec60870_104.utype"], 16) << 2 | 3
        head = dict(function=control, role="request" if control in (7, 19, 67) else "response")
        return head | nothing | dict(station=None, partner=None, sequence=None), [], True
    if tree is None or "iec60870_104.tx" not in said:
        return None
    about = _fields(tree)
    head = dict(
        station=int(about["iec60870_asdu.addr"]),
        partner=int(about["iec60870_asdu.oa"]),
        function=int(about["iec60870_asdu.causetx"]),
        sequence=int(said["iec60870_104.tx"]),
    )
    if head["function"] in (1, 2, 3, 6, 7, 8, 9, 10, 20):
        head["role"] = "request" if head["function"] in (6, 8) else "response"
    return head | nothing, list(tshark_points.POINTS["iec104"][1](tree)), True


def _operation(protocol, function, told):
    """The word of docs/search/POINTS.md for what a message does with a point, or None if this
    module does not know it."""
    if protocol == "dnp3":
        if function in (129, 130):
            return "answer" if told["type"].partition("v")[0] in ("g12", "g41") else "report"
        return {2: "write", 3: "select"}.get(function, "command" if function in (4, 5, 6) else None)
    if function == 6:
        kind = int(told["type"])
        asks = {103: "write", 100: "read", 101: "read", 102: "read"}
        asks |= dict.fromkeys((*range(45, 52), *range(58, 65)), "command")
        return "select" if told["select"] else asks.get(kind)
    return {1: "report", 2: "report", 3: "report", 20: "report", 8: "cancel"}.get(
        function, "answer" if function in (7, 9, 10) else None
    )


def _point_differs(protocol, function, row, told, base):
    """The members of the row of a point of which TShark says something else."""
    names = tshark_points.differences(row, told, base)
    wanted = dict(
        operation=_operation(protocol, function, told),
        kind=KINDS.get(told["type"].partition("v")[0]),
        last_point=told["point"],
    )
    return names + [
        name
        for name, value in wanted.items()
        if name not in names and row[name] != value and (value is not None or name == "last_point")
    ]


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
        # When each packet of a direction was sent.
        self.seen = collections.defaultdict(set)

    def add(self, packet):
        ends = way = None
        layers = [tree for tree in packet if tree.tag == "proto"]
        frame, self.vlans, self.networks = None, [], 0
        for n, tree in enumerate(layers):
            name = tree.get("name")
            if name == "frame":
                said = _fields(tree)
                frame = int(said["frame.number"])
                self.times[frame] = _time(said["frame.time_epoch"])
            elif name in ("vlan", "ieee8021ad"):
                self.vlans.append(int(_fields(tree)[name + ".id"]))
            elif name in ("ip", "ipv6"):
                said = _fields(tree)
                ends, self.networks = (said[name + ".src"], said[name + ".dst"]), self.networks + 1
            elif name == "tcp" and ends:
                way = self._segment(frame, ends, tree, packet)
            elif way and name == NAMES[way.protocol]:
                after = layers[n + 1] if n + 1 < len(layers) else None
                self._message(frame, way, tree, after)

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
        # The packets with the parts of a split one, in the order of the parts. Then those with the
        # parts of a message. Only the first message of a packet can have begun before it.
        self.parts = _shown(packet, "ip.fragment") + _shown(packet, "ipv6.fragment")
        self.before = [n for n in _shown(packet, "tcp.segment") if n != frame]
        self.seen[way] |= {self.times[n] for n in (frame, *self.parts) if n in self.times}
        return way

    def _message(self, frame, way, tree, after):
        asking = way.destination[1] in self.ports
        if way.protocol == "modbus":
            shown = after is not None and after.get("name") == "modbus"
            found = _modbus(tree, after, asking) if shown else None
        elif way.protocol == "dnp3":
            found = _dnp3(tree)
        else:
            shown = after is not None and after.get("name") == "iec60870_asdu"
            found = _iec104(tree, after if shown else None)
        frames, self.before = {frame, *self.before, *self.parts}, []
        if found is None:
            return
        head, points, whole = found
        side = head.get("role")
        if way.protocol == "modbus":
            side = "request" if asking else "response"
            # The row of a reply is that of its request, if there is one.
            head |= dict(role=side) if asking else {}
        links = _shown(tree, "dnp3.al.fragment")
        if len(frames) == 1 and len(links) < 2:
            # Otherwise the place is one in the joined bytes.
            head["offset"] = int(tree.get("pos"))
        if self.networks == 1:
            head["scope"] = [n for n in self.vlans if n]
        frames = tuple(sorted({*frames, *links}))
        time = min(self.times[n] for n in frames if n in self.times)
        pieces = tuple(self.times[n] for n in self.parts if n in self.times)
        self.messages.append(Message(way, time, frames, head, points, whole, side, pieces))


def _moment(clock):
    """The nanoseconds of a clock as its file has it, or None if it does not stand for a time."""
    if clock is None:
        return None
    code = clock["resolution_code"]
    steps = (2 if code & 128 else 10) ** (code & 127)
    time = (Fraction(int(clock["ticks"]), steps) + int(clock["offset_seconds"])) * 10**9
    return str(time)


def _end(end):
    return end and (end["address"], end["port"])


# How a member of a row is compared, if not as it is. A tag with the number 0 is no VLAN.
_SAYS = dict(
    **dict.fromkeys(("source", "destination", "client", "server"), _end),
    **dict.fromkeys(("clock", "request_clock", "response_clock"), _moment),
    scope=lambda scope: [n for n in scope["vlans"] if n],
)


def _row_says(row, name):
    value = row[name]
    return _SAYS[name](value) if name in _SAYS and value is not None else value


class Rows:
    """What the workspace has of the same packets."""

    def __init__(self, search, ports, place, start, end, site=None):
        self.site = site
        # The rows of each message, those of its points, and its direction.
        self.messages = collections.defaultdict(list)
        # By the place of their value, for each kind of point and its number.
        self.points = collections.defaultdict(list)
        # The directions of which there is anything, and what is wrong with a row whatever TShark
        # says: its protocol and the member.
        self.ways, self.wrong = set(), []
        for port, protocol in ports.items():
            rows = {}
            for name in RELATIONS[protocol]:
                found = search.rows(name, start - BEFORE, end, port=port)
                rows[name] = [self._members(protocol, name, row) for row in found]
            if protocol == "modbus":
                self._modbus(rows)
            else:
                self._points(protocol, rows["points"], place)

    def _members(self, protocol, name, row):
        """The row, with None for each member that it lacks. Look at what the description of the
        recorder and the list of the snapshot say of it, too."""
        wanted = recorder_rows.members(name)
        others = [*(wanted ^ row.keys() - {"part"})]
        row = dict.fromkeys(wanted) | row
        if row["schema"] != recorder_rows.MEMBERS[name]["schema"](None):
            others.append("schema")
        if row.get("protocol", protocol) != protocol:
            others.append("protocol")
            row["protocol"] = protocol
        if self.site and row["capture_point"] != self.site.capture_point:
            others.append("capture_point")
        if self.site:
            versions = self.site.versions.values()
            others += [
                member
                for n, member in enumerate(("epoch", "revision"))
                if row[member] not in {version[n] for version in versions}
            ]
        self.wrong += [(protocol, other) for other in others]
        return row

    def _numbered(self, protocol, ordinals):
        """The rows of a message have the numbers from 0 on."""
        if {*ordinals} != {*range(len(ordinals))}:
            self.wrong.append((protocol, "ordinal"))

    def _modbus(self, rows):
        sessions = collections.defaultdict(lambda: dict(exchanges=[], items=[]))
        for name, found in rows.items():
            for row in found:
                sessions[row["session"]][name].append(row)
        for each in sessions.values():
            if not each["exchanges"]:
                # Each value has one.
                self.wrong.append(("modbus", "client"))
                continue
            row = each["exchanges"][0]
            client, server = _end(row["client"]), _end(row["server"])
            for (source, time, _), one in gather("modbus", each, client).items():
                points = [found[0] for _, found in sorted(one.points.items())]
                self._numbered("modbus", [*one.points])
                ends = (client, server) if source == client else (server, client)
                way = Way("modbus", *ends)
                self.ways.add(way)
                every = [*one.exchanges, *points]
                self.messages["modbus", source, time].append((every, points, way))

    def _points(self, protocol, rows, place):
        seen = {}
        for row in rows:
            source, time = _end(row["source"]), int(row["time_ns"] or 0)
            way = Way(protocol, source, _end(row["destination"]))
            self.ways.add(way)
            if (key := (way, time, row["offset"])) not in seen:
                seen[key] = []
                self.messages[protocol, source, time].append((seen[key], [], way))
            seen[key].append(row)
            if row["item"] == "point":
                key = protocol, source, place(row), row["type"], row["point"]
                self.points[key].append(row)
        for found in seen.values():
            self._numbered(protocol, [row["ordinal"] for row in found])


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


def _head_differs(message, rows):
    """The members in which one of the rows of a message says something else."""
    way, side, time = message.way, message.side, str(message.time)
    told = dict(message.head, source=way.source, destination=way.destination)
    told |= dict(time_ns=time, clock=time)
    if way.protocol == "modbus":
        ends = way[1:] if side == "request" else way[:0:-1]
        told |= dict(zip(("client", "server"), ends, strict=True))
    if side:
        told |= {side + "_time_ns": time, side + "_clock": time}
    found = {}
    for row in rows:
        members = recorder_rows.members(relation(row))
        for name in told.keys() & members:
            wanted = told[name]
            if name == "operation" and way.protocol == "modbus" and "client" not in row:
                wanted = "write" if side == "request" else "read"
            if _row_says(row, name) != wanted:
                found[name] = True
    return [*found]


def _values_differ(message, rows, place, file):
    """The members in which the values of a Modbus message, or their registers, are others."""
    told, asking = message.points, message.side == "request"
    if [value for _, value in told] != [str(row["value"]) for row in rows]:
        return ["value"]
    found = {}
    direct = message.head["source_function"] in (5, 6)
    for (number, _), row in zip(told, rows, strict=True):
        # The registers of a reply are open as long as its request is, for each of the two.
        first = told[0][0]
        wanted = dict(address=number, starting_address=first)
        found |= {
            name: True
            for name, value in wanted.items()
            if None not in (value, row[name]) and value != row[name]
        }
        bases = "pairing_read_mapping", "earlier_request"
        if asking:
            bases = ("direct_wire_field" if direct else "starting_address_plus_record_ordinal",)
        elif row["address"] is None:
            bases = (None,)
        found |= dict.fromkeys(["address_basis"] if row["address_basis"] not in bases else ())
        if (row["address"] is None) != (row["starting_address"] is None):
            found["starting_address"] = True
        if place(row) not in {(file, n) for n in message.frames}:
            found["frame"] = True
    return [*found]


class Second:
    """Read the beginning of some files with TShark."""

    def __init__(self, places, ports, reader, site=None):
        """`site` has what the description of the recorder and the list of the snapshot say."""
        self.places, self.ports, self.reader = sample(places), ports, reader
        self.site, self.version = site, reader.version()
        self.agreement = Agreement(places)
        self.read, self.packets, self.why = 0, 0, []
        # The protocols of which TShark has a message.
        self.spoken = set()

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
        rows = Rows(search, self.ports, place, min(times), max(times) + 1, self.site)
        self._compare(packets, rows, one.place, place, min(times), len(kept))

    def verdict(self):
        """None if a file of the sample was not read, too."""
        found = self.agreement.verdict()
        return None if found and self.read < len(self.places) else found

    def _compare(self, packets, rows, file, place, start, count):
        add, left = self.agreement.add, []
        for protocol, name in rows.wrong:
            add(protocol, "messages", (file, None), "differ", [name])
        # When the two said the same of a message in each direction. After that TShark has its
        # place again.
        self.agreed = collections.defaultdict(set)
        # What became of each direction, and the messages that a gap excuses.
        self.ways, excused = collections.defaultdict(set), collections.defaultdict(set)
        for message in packets.messages:
            self.spoken.add(message.way.protocol)
            left += self._message(message, rows, file, place)

        def lost(way, time):
            """Whether TShark can have lost its place, and has not found it again. That says
            nothing of a direction that the workspace does not have at all."""
            gap = max((gap for gap in packets.gaps.get(way, ()) if gap <= time), default=None)
            if gap is None or way not in rows.ways:
                return False
            if any(gap <= agreed < time for agreed in self.agreed[way]):
                return False
            times = excused[way, gap]
            if len(times) < LOOSE:
                times.add(time)
            return time in times

        for message, what, where in left:
            way = message.way
            part = not message.whole and way in rows.ways
            loose = part or packets.again & {*message.frames} or lost(way, message.time)
            verdict = "not_compared" if loose else "only_tshark"
            add(way.protocol, what, where, verdict)
            self.ways[way].add(verdict)
        self._others(packets, rows, file, start, count, lost)
        for way, verdicts in self.ways.items():
            # One message on which the two agree shows that both have the direction.
            order = "agree", "differ", "only_tshark", "only_workspace", "not_compared"
            verdict = next(name for name in order if name in verdicts)
            add(way.protocol, "directions", (file, None), verdict)

    def _message(self, message, rows, file, place):
        """What the workspace lacks of one message."""
        way, protocol = message.way, message.way.protocol
        add, missing = self.agreement.add, []
        for time in message.pieces:
            if rows.messages.get((protocol, way.source, time)):
                message = message._replace(time=time)
                break
        where = file, message.frames[-1]
        there = rows.messages.get((protocol, way.source, message.time), [])
        names = "function", "source_function", "transaction_id", "sequence", "destination"

        def alike(one):
            return not {*_head_differs(message, one[0][:1])} & {*names}

        # A later fragment of a DNP3 message is a part of the row of the first one.
        part = protocol == "dnp3" and not message.whole
        found = next(filter(alike, there), there[0] if there else None)
        if part:
            pass
        elif found is None:
            missing.append((message, "messages", where))
        else:
            there.remove(found)
            heads, points, _ = found
            fields = _head_differs(message, heads)
            if protocol == "modbus":
                fields += _values_differ(message, points, place, file)
            verdict = "differ" if fields else "agree"
            self.ways[way].add(verdict)
            if not fields:
                self.agreed[way].add(message.time)
            add(protocol, "messages", where, verdict, fields)
        if protocol == "modbus":
            return missing
        base = None
        for told in message.points:
            if told["type"] == "g51v1" and told["time"]:
                base = tshark_points.milliseconds(told["time"])
            keys = (
                (protocol, way.source, (file, n), told["type"], told["point"])
                for n in message.frames
            )
            same = next((rows.points[key] for key in keys if rows.points.get(key)), None)
            if same is None:
                missing.append((message, "points", where))
                continue
            function = message.head["function"]
            fields = _point_differs(protocol, function, same.pop(0), told, base)
            add(protocol, "points", where, "differ" if fields else "agree", fields)
        return missing

    def _others(self, packets, rows, file, start, count, lost):
        """What only the workspace has."""
        add = self.agreement.add
        latest, last = {}, {}
        for message in packets.messages:
            latest[message.way] = max(latest.get(message.way, 0), message.time)
        again = {packets.times[n] for n in packets.again}
        left = [
            (way, time, heads[0].get("offset") or 0)
            for (_, _, time), found in rows.messages.items()
            for heads, _, way in found
            if time >= start or time < 0
        ]
        for way, time, offset in left:
            last[way] = max(last.get(way, (0, 0)), (time, offset))

        def loose(way, time, offset):
            if time not in packets.seen.get(way, ()):
                return False  # TShark has no such packet.
            # The last message in a direction can end in the next file.
            edge = time >= latest.get(way, 0) and (time, offset) == last.get(way)
            return edge or time in again or lost(way, time)

        for way, time, offset in left:
            verdict = "not_compared" if loose(way, time, offset) else "only_workspace"
            add(way.protocol, "messages", (file, None), verdict)
            self.ways[way].add(verdict)
        for (protocol, source, at, kind, _), found in rows.points.items():
            if at is None or at[0] != file or at[1] > count:
                continue
            for row in found:
                verdict, way = "only_workspace", Way(protocol, source, _end(row["destination"]))
                if kind in tshark_points.UNSHOWN or row["operation"] == "read":
                    # TShark names no single point that a request asks for.
                    verdict = "not_shown"
                elif loose(way, int(row["time_ns"] or 0), row["offset"]):
                    verdict = "not_compared"
                add(protocol, "points", at, verdict)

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
            # Nothing was compared of these, because TShark saw no message of them.
            protocols_without_a_message=sorted({*self.ports.values()} - self.spoken),
            members_not_compared=sorted(UNTOLD),
            differences=self.agreement.differences,
            why=sorted(set(self.why)),
        )
