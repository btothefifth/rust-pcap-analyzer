"""Whether a workspace finds every message that was sent, and says of it what was sent.

One side is the book of the writer. The other is what the public search gives, page after page.
Each message and each point is held against its own counterpart, so one that is left out and
another one that is there twice are two faults, and not none.

`MEANING` is the only place that knows the words of the program for what became of a message."""

import collections
import math
from itertools import pairwise
from typing import NamedTuple

from scripts.recorder_book import Connection, Point

# A search takes no more expected rows than this at a time, and a page has at most `PAGE`.
WINDOW, PAGE = 2000, 200
# So far from all captures an end of a period is an open one.
OPEN = 2**110
# How many differences a receipt describes.
SHOWN = 20
# What each word of the program claims.
MEANING = dict(
    # The reply is there, and it accepts or refuses.
    answered="replied",
    rejected="refused",
    exception="refused",
    # A reply is there, and perhaps it is not the one. See `association` too.
    candidate="possible",
    # It is open which one belongs to it, or something is missing.
    ambiguous="unclear",
    unresolved="unclear",
    # Nothing came until the end of the connection, or of what was recorded.
    unanswered="silent",
    open="silent",
    # It needs no other message.
    no_response_expected="alone",
    reported="alone",
    # The other half was decoded apart from it, and has a row of its own.
    answered_later="apart",
    asked_earlier="apart",
    # A reply without a request.
    no_request="orphan",
)
# The program gives the place of the first field that it names and not that of the first byte.
FIRST_FIELD = dict(dnp3=3, iec104=1)
VERDICTS = (
    # From here on nothing is wrong.
    *("right", "uncertain", "ambiguous", "lost_on_purpose"),
    *("uncertain_without_a_reason", "wrong_quality", "wrong_time", "wrong_value"),
    *("wrong_partner", "falsely_certain", "missing", "duplicated", "unexpected"),
)
_RANK = {name: n for n, name in enumerate(VERDICTS)}
FAULTS = VERDICTS[4:]


class Said(NamedTuple):
    """What one row says of a message."""

    outcome: str
    sure: bool
    # Whether it is certain that a message begins there.
    framed: bool
    # When the message on the other side of the pair was sent.
    partner: int | None


class Seen:
    """One message as the search gives it, gathered from its rows."""

    def __init__(self, protocol, head):
        self.protocol, self.head = protocol, head
        self.points = collections.defaultdict(list)
        # A Modbus message has a row for itself, and none of its points need to have one.
        self.rows = []

    def copies(self):
        if self.rows:
            return len(self.rows)
        return min(map(len, self.points.values()))


class SeenPoint(NamedTuple):
    point: Point
    # The file and the number of the packet with the value.
    place: tuple
    said: Said


def _number(text):
    return None if text is None else int(text)


def _end(end):
    return end["address"], end["port"]


def _said(row, partner):
    sure, framed = row["association"] == "verified", row["framing"] == "verified"
    return Said(row["outcome"], sure, framed, _number(row[partner]))


def _of_points(rows, place, found):
    for row in rows:
        protocol = row["protocol"]
        offset = row["offset"] - FIRST_FIELD[protocol]
        key = _end(row["source"]), int(row["time_ns"]), offset
        head = {k: row[k] for k in ("station", "partner", "function", "sequence")}
        if protocol == "dnp3":
            head["iin"] = row["iin"]
        one = found.setdefault(key, Seen(protocol, head))
        time = row["device_time"]
        point = Point(
            *(row["item"], row["type"], row["operation"], row["point"], row["last_point"]),
            *(row["value"], row["value_type"], row["quality"] and sorted(row["quality"])),
            row["command_status"],
            time and [time["basis"], time["value"], time["invalid"]],
            {item["name"]: item["value"] for item in row["details"]},
        )
        if row["quality"] == []:
            point = point._replace(quality=[])
        partner = "response_time_ns" if row["role"] == "request" else "request_time_ns"
        where = place(row)
        one.points[row["ordinal"]].append(SeenPoint(point, where, _said(row, partner)))


def _of_exchanges(rows, found):
    """A row has a request and its reply, or one of them alone."""
    for row in rows:
        asking, told = row["role"] == "request", row["response_time_ns"] is not None
        numbers = dict(
            unit=row["unit_id"],
            transaction=row["transaction_id"],
            function=row["source_function"],
        )
        span = row["read"] or row["write"]
        if asking:
            head = numbers | dict(span=span and [span["start"], span["quantity"]], exception=None)
            key = _end(row["client"]), int(row["request_time_ns"]), None
            one = found.setdefault(key, Seen("modbus", head))
            one.rows.append(_said(row, "response_time_ns"))
        if told:
            head = numbers | dict(span=None, exception=row["exception_code"])
            key = _end(row["server"]), int(row["response_time_ns"]), None
            one = found.setdefault(key, Seen("modbus", head))
            one.rows.append(_said(row, "request_time_ns"))


def _of_items(rows, client, place, found):
    for row in rows:
        reading = row["operation"] == "read"
        sender = _end(row["server"]) if reading else client
        own, partner = ("response", "request") if reading else ("request", "response")
        key = sender, int(row[own + "_time_ns"]), None
        one = found.setdefault(key, Seen("modbus", None))
        form = "boolean" if row["space"] == "coil" else "unsigned"
        point = Point(
            *("point", row["space"], row["operation"], row["address"], row["address"]),
            *(str(row["value"]), form),
        )
        said = _said(row, partner + "_time_ns")
        one.points[row["ordinal"]].append(SeenPoint(point, place(row), said))


def gather(protocol, rows, client, place):
    """The messages of one connection, by who sent them, when and where in the packet. `rows` has
    those of each relation, and `place` gives the file and the number of the packet of a row."""
    found = {}
    if protocol == "modbus":
        _of_exchanges(rows["exchanges"], found)
        _of_items(rows["items"], client, place, found)
    else:
        _of_points(rows["points"], place, found)
    return found


class Search:
    """The public search, with all pages of each answer."""

    def __init__(self, call, snapshot):
        self.call, self.snapshot = call, snapshot
        # What the search itself counts, and what its pages have.
        self.counted = self.given = 0
        self.reasons = set()

    def sessions(self, port):
        """The connections on a port by their two ends, with the sessions of each."""
        found, cursor = collections.defaultdict(list), {}
        where = {"transport": "tcp", "or": [{"responder_port": port}, {"initiator_port": port}]}
        while cursor is not None:
            request = dict(snapshot=self.snapshot, where=where, limit=100, **cursor)
            page = self.call("search-sessions", request)
            for row in page["rows"]:
                pair = ends(row)
                # After a gap the first packet can be one of the server.
                found[pair if pair[1][1] == port else pair[::-1]].append(row["session"])
            cursor = page["next_cursor"] and dict(cursor=page["next_cursor"])
        return found

    def rows(self, relation, sessions, start, end, port=None):
        """Every row of these sessions, or of a port, in a period. An open one has None for its
        end."""
        chosen = dict(sessions=sessions) if port is None else dict(port=port)
        bounds = dict(time_ns_ge=start, time_ns_lt=end)
        where = {name: str(value) for name, value in bounds.items() if value is not None}
        found, cursor = [], {}
        while cursor is not None:
            page = self.call(
                "search-transactions",
                dict(
                    snapshot=self.snapshot,
                    mode="available",
                    relation=relation,
                    page_size=PAGE,
                    include_quality=False,
                    include_sessions=False,
                    limits=dict(candidates=4096, rows=16384),
                    selector=dict(time_ns=[str(start or -OPEN), str(end or OPEN)], **chosen),
                    where=where,
                    **cursor,
                ),
            )
            found += page["rows"]
            self.reasons.update(page["reasons"])
            cursor = page["next_cursor"] and dict(cursor=page["next_cursor"])
        self.counted += page["counts"]["matched"]
        self.given += len(found)
        return found


def ends(row):
    """The two ends of a session, the one that opened it first."""
    return tuple((row[side + "_ip"], row[side + "_port"]) for side in ("initiator", "responder"))


def compare(call, snapshot, ports, written, gone, place):
    """Look up every message on these ports, and give the tally and the search. `written` is the
    book, and `gone` says what is missing of it on purpose."""
    search, tally = Search(call, snapshot), Tally()
    for port, protocol in ports.items():
        found = search.sessions(port)
        sent = {
            connection.ends: connection
            for connection in written.connections
            if connection.transport == "tcp" and connection.ends[1][1] == port
        }
        for pair in sorted(found.keys() | sent.keys()):
            connection = sent.get(pair) or Connection(-1, "tcp", pair, 0, None, {})
            messages = written.messages(connection.number)
            sessions, seen = found.get(pair), {}
            if sessions:
                seen = look(search, protocol, pair[0], sessions, messages, place)
            Comparison(connection, messages, seen, gone, tally).run()
    return tally, search


RELATIONS = dict(modbus=("exchanges", "items"), dnp3=("points",), iec104=("points",))


def look(search, protocol, client, sessions, expected, place):
    """Everything that the search has of one connection."""
    edges, waiting = [None], 0
    for message in expected:
        waiting += 1 + len(message.points)
        if waiting > WINDOW:
            edges.append(message.time)
            waiting = 0
    rows = {name: [] for name in RELATIONS[protocol]}
    for start, end in pairwise([*edges, None]):
        for name, found in rows.items():
            found += search.rows(name, sessions, start, end)
    return gather(protocol, rows, client, place)


class Tally:
    """How many messages and points came out in each way, by protocol and by what they were for."""

    def __init__(self):
        self.messages, self.points = (
            collections.defaultdict(collections.Counter) for _ in range(2)
        )
        self.differences = []

    def add(self, counts, message, verdict, field=None, count=1, place=None):
        """`place` is the file and the number of the packet. A receipt with them has nothing of
        the content."""
        protocol, kind = message
        counts[protocol, kind][verdict] += count
        if verdict in FAULTS and len(self.differences) < SHOWN:
            file, packet = place or (None, None)
            told = dict(protocol=protocol, kind=kind, verdict=verdict, field=field)
            told["of"] = "message" if counts is self.messages else "point"
            self.differences.append(told | dict(file=file, packet=packet))

    def count(self, *verdicts):
        both = [*self.messages.values(), *self.points.values()]
        return sum(counts[verdict] for counts in both for verdict in verdicts)

    def told(self):
        """For a receipt."""

        def table(counts):
            found = collections.defaultdict(dict)
            for (protocol, kind), each in sorted(counts.items()):
                found[protocol][kind] = {name: each[name] for name in VERDICTS if each[name]}
            return dict(found)

        return dict(
            messages=table(self.messages),
            points=table(self.points),
            differences=self.differences,
        )


class Lost(NamedTuple):
    """The files that never came on purpose, and the times that they cover."""

    files: frozenset = frozenset()
    periods: tuple = ()

    def since(self, connection):
        """From when on nobody can know everything of a connection."""
        ended = math.inf if connection.closed is None else connection.closed
        cuts = [a for a, b in self.periods if connection.opened < b and a <= ended]
        return min(cuts, default=math.inf)

    def whole(self, message):
        return not any(file in self.files for file, _ in message.packets)

    def gone(self, message):
        return all(file in self.files for file, _ in message.packets)


def lost(rows):
    """What a list of files says about those that are missing on purpose."""
    begin, periods, files = 0, [], set()
    for row in rows:
        if row["fault"] == "missing":
            files.add(row["file"])
            periods.append((begin, row["until_ns"]))
        begin = row["until_ns"]
    return Lost(frozenset(files), tuple(periods))


class Side(NamedTuple):
    """What is expected of one message."""

    message: object
    # The other half of the pair, or None.
    partner: object
    # Whether that is in the files that came.
    there: bool
    refused: bool


def _claim(side, said, other):
    """What a row says of the pair, held against what was sent. `other` is what the row of the
    other half says, if the two were decoded apart."""
    meaning = MEANING[said.outcome]
    paired = meaning in ("replied", "refused", "possible")
    sure = said.sure and said.framed and meaning != "possible"
    if side.message.ambiguous:
        definite = sure or meaning in ("silent", "alone", "orphan")
        return "falsely_certain" if definite else "ambiguous"
    if side.partner is None:
        # Nothing answers it. Either it asks for no reply, or nobody gave one.
        if meaning == ("silent" if side.message.asks else "alone"):
            return "right" if said.framed else "uncertain"
        return _wrong(meaning, sure)
    if not side.there:
        return _wrong(meaning, sure)
    if paired:
        if said.partner != side.partner.time:
            return "falsely_certain" if sure else "wrong_partner"
        if meaning != "possible" and (meaning == "refused") != side.refused:
            return "wrong_value"
        return "right" if sure else "uncertain"
    if meaning == "apart" and other:
        # The row of the reply says whether it knows this request.
        sure = other.sure and other.framed and other.partner == side.message.time
        return "right" if sure else "uncertain"
    return "uncertain" if meaning in ("apart", "unclear") else "falsely_certain"


def _wrong(meaning, sure):
    """A statement about a message that has no other half in the files."""
    if meaning in ("unclear", "apart"):
        return "uncertain"
    if meaning in ("replied", "refused", "possible") and not sure:
        return "wrong_partner"
    return "falsely_certain"


def _differs(expected, found, said):
    """The first thing that a point says otherwise than it was sent."""
    paired = MEANING[said.outcome] in ("replied", "refused", "possible")
    if not paired:
        # Only the reply says what became of a command, and only the request says of which
        # registers the values are.
        if found.status is None:
            expected = expected._replace(status=None)
        if found.first is None and expected.type in ("holding_register", "input_register"):
            expected = expected._replace(first=None, last=None)
    for verdict, names in (
        ("wrong_value", ("item", "type", "operation", "first", "last", "value", "form", "details")),
        ("wrong_quality", ("quality", "status")),
        ("wrong_time", ("time",)),
    ):
        for name in names:
            if getattr(expected, name) != getattr(found, name):
                return verdict, name
    return None


class Comparison:
    """The messages of one connection as they were sent, held against those that were found."""

    def __init__(self, connection, messages, seen, lost, tally):
        self.connection, self.messages, self.seen = connection, messages, seen
        self.lost, self.tally = lost, tally
        self.since = lost.since(connection)
        numbered = {message.number: message for message in messages}
        self.partners = {}
        for message in messages:
            if message.answers is not None:
                self.partners[message.number] = numbered[message.answers]
                self.partners[message.answers] = message

    def key(self, message):
        offset = None if message.protocol == "modbus" else message.offset
        return self.connection.ends[message.side], message.time, offset

    def run(self):
        left = dict(self.seen)
        for message in self.messages:
            name = message.protocol, message.kind
            if self.lost.gone(message):
                # Whatever is found of it is something that nobody sent.
                self.tally.add(self.tally.messages, name, "lost_on_purpose")
                if message.points:
                    count = len(message.points)
                    self.tally.add(self.tally.points, name, "lost_on_purpose", count=count)
                continue
            one = left.pop(self.key(message), None)
            if one is None:
                whole = self.lost.whole(message)
                verdict = "missing" if whole else "lost_on_purpose"
                places = message.packets[0]
                self.tally.add(self.tally.messages, name, verdict, place=places)
                if message.points:
                    count = len(message.points)
                    self.tally.add(self.tally.points, name, verdict, count=count, place=places)
                continue
            self._message(message, one, name)
        for one in left.values():
            self._unexpected(one)

    def _unexpected(self, one):
        name = one.protocol, "nobody_sent_it"
        places = [found.place for points in one.points.values() for found in points]
        place = min(places, default=None)
        self.tally.add(self.tally.messages, name, "unexpected", count=one.copies(), place=place)
        if places:
            self.tally.add(self.tally.points, name, "unexpected", count=len(places), place=place)

    def _message(self, message, one, name):
        found, place = [], message.packets[0]
        if one.head is not None and one.head != message.head:
            field = next((k for k in message.head if message.head[k] != one.head.get(k)), "head")
            found.append(("wrong_value", field))
        for said, status in self._statements(message, one):
            found.append((self._claim(message, said, status), "outcome"))
        if not found:
            # Its points have rows, and it has none itself.
            found.append(("missing", "exchange"))
        verdict, field = max(found, key=lambda each: _RANK[each[0]])
        self.tally.add(self.tally.messages, name, verdict, field, place=place)
        if one.copies() > 1:
            more = one.copies() - 1
            self.tally.add(self.tally.messages, name, "duplicated", count=more, place=place)
        self._points(message, one, name, "right" if verdict in FAULTS else verdict)

    def _claim(self, message, said, status):
        """`status` is the state of the command that the row is about, if it is about one."""
        partner = self.partners.get(message.number)
        there = partner is not None and self.lost.whole(partner)
        reply = partner if message.asks else message
        beside = self.seen.get(self.key(partner)) if there else None
        other = beside and next(iter(self._statements(partner, beside)), (None,))[0]
        refused = bool(reply and reply.refuses) or bool(status)
        verdict = _claim(Side(message, partner, there, refused), said, other)
        latest = max(message.time, partner.time if partner else message.time)
        # Only what is missing on purpose is a reason for doubt.
        if verdict == "uncertain" and latest < self.since:
            return "uncertain_without_a_reason"
        return verdict

    def _statements(self, message, one):
        """What each row says of the pair, and the state of the command that it is about."""
        if message.protocol == "modbus":
            return [(said, None) for said in one.rows]
        return [
            (found.said, _status(message, ordinal))
            for ordinal, rows in sorted(one.points.items())
            for found in rows
        ]

    def _points(self, message, one, name, fine):
        """Hold the points against those that were sent. One that is right is as certain as its
        message, which `fine` says."""
        add, points = self.tally.add, self.tally.points
        packets = {tuple(packet) for packet in message.packets}
        # A packet of a message in several can be missing. Then the rest of it is still true.
        absent = "missing" if self.lost.whole(message) else "lost_on_purpose"
        for ordinal, expected in enumerate(message.points):
            rows, place = one.points.get(ordinal, ()), message.packets[0]
            if not rows:
                add(points, name, absent, place=place)
                continue
            first = rows[0]
            verdict, field = _differs(expected, first.point, first.said) or (fine, None)
            if verdict == fine and first.place not in packets:
                verdict, field = "wrong_value", "packet"
            claims = [self._claim(message, found.said, expected.status) for found in rows]
            claim = max(claims, key=_RANK.get)
            if verdict == fine and claim in FAULTS:
                verdict, field = claim, "outcome"
            add(points, name, verdict, field, place=place)
            if len(rows) > 1:
                add(points, name, "duplicated", count=len(rows) - 1, place=place)
        for ordinal, rows in one.points.items():
            if ordinal >= len(message.points):
                add(points, name, "unexpected", count=len(rows), place=rows[0].place)


def _status(message, ordinal):
    return message.points[ordinal].status if ordinal < len(message.points) else None
