"""Whether a workspace finds every message that was sent, and says of it what was sent.

One side is the book of the writer. The other is what the public search gives, page after page.
Each message and each point is held against its own counterpart, so one that is left out and
another one that is there twice are two faults, and not none.

The recording is compared in pieces: one connection in the time of one file. So the memory that this
takes does not grow with the length of a run. If there are too many pieces for the time of the
run, a random part of them is compared, and the receipt says so."""

import collections
import hashlib
from itertools import chain
from typing import NamedTuple

from scripts import recorder_names, recorder_rows, recorder_sessions
from scripts.recorder_claims import FAULTS, RANK, VERDICTS, Pair, judge
from scripts.recorder_rows import LOOKED, RELATIONS, Told, asking

# A search takes no more expected rows than this at a time, and a page has at most `PAGE`.
WINDOW, PAGE = 2000, 200
# So far from all captures an end of a period is an open one.
OPEN = 2**110
# How many differences a receipt describes.
SHOWN = 20
# How many rows a check looks up for each second of the run, and at least. Each piece takes as long
# as some rows more. On a busy computer a search gives about 4,000 rows in a second.
PER_SECOND, AT_LEAST, PIECE = 1500, 300_000, 300
# How many sessions are looked at in which nobody sent such a message, and how many at once.
OTHERS, TOGETHER = 5000, 200
# What a message there is counted as. It has a check of its own.
ELSEWHERE = "on_another_connection"


class Search:
    """The public search, with all pages of each answer."""

    def __init__(self, call, snapshot):
        self.call, self.snapshot = call, snapshot
        # What the search itself counts, and what its pages have.
        self.counted = self.given = 0
        self.reasons = set()
        # Which session, epoch and part it looked at, and by which name.
        self.looked = []

    def rows(self, relation, start=None, end=None, **chosen):
        """Every row of these `sessions`, or of a `port`, in a period. An open one has None for its
        end."""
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
                    include_sessions=True,
                    limits=dict(candidates=4096, rows=16384),
                    selector=dict(time_ns=[str(start or -OPEN), str(end or OPEN)], **chosen),
                    where=where,
                    **cursor,
                ),
            )
            found += page["rows"]
            cursor = page["next_cursor"] and dict(cursor=page["next_cursor"])
        self.looked = [{name: one.get(name) for name in LOOKED} for one in page["sessions"]]
        self.reasons.update(page["reasons"])
        self.counted += page["counts"]["matched"]
        self.given += len(found)
        return found


class Tally:
    """How many messages and points came out in each way, by protocol and by what they were for."""

    def __init__(self):
        self.messages, self.points = (
            collections.defaultdict(collections.Counter) for _ in range(2)
        )
        self.differences = []
        # The pairs that have to be certain by the book, and those that are.
        self.certain = collections.defaultdict(lambda: dict(at_least=0, found=0))
        self.compared = dict(sample=False, other_sessions=0, of_other_sessions=0)
        self.ids = recorder_names.Once()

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

    @property
    def elsewhere(self):
        """How many messages are on connections on which nobody sent any."""
        return sum(n["unexpected"] for (_, kind), n in self.messages.items() if kind == ELSEWHERE)

    def told(self):
        """For a receipt."""

        def table(counts):
            found = collections.defaultdict(dict)
            for (protocol, kind), each in sorted(counts.items()):
                found[protocol][kind] = {name: each[name] for name in VERDICTS if each[name]}
            return dict(found)

        return dict(
            messages_compared=self.compared,
            messages=table(self.messages),
            points=table(self.points),
            certain_pairs=dict(sorted(self.certain.items())),
            differences=self.differences,
        )


class Piece(NamedTuple):
    """What one connection said in the time of one file, or in a part of that."""

    connection: object
    # Its sessions, as `recorder_sessions` found them.
    held: list
    messages: list
    # Only what lies in this time is compared. None for an open end.
    begin: int | None
    end: int | None

    def window(self):
        """The time in which the messages and their other halves are."""
        times = [m.partner.time for m in self.messages if m.partner]
        begin = None if self.begin is None else min([self.begin, *times])
        return begin, None if self.end is None else max([self.end, *(t + 1 for t in times)])

    def has(self, time):
        return (self.begin is None or self.begin <= time) and (self.end is None or time < self.end)

    def before(self, file):
        """The sessions with the packets of a file, and how many packets of the connection come
        before each and are not in it."""
        shares = self.connection.files.items()
        return {
            one.row["session"]: sum(
                share.packets for n, share in shares if n < file and n not in one.files
            )
            for one in self.held
            if file in one.files
        }


def pieces(connection, held, messages, file, times):
    """Divide what a connection said in the time of a file. Nobody sent anything before its first
    file or after its last one, so these have open ends."""
    files, (begin, end) = connection.files, times
    begin, end = None if file == min(files) else begin, None if file == max(files) else end
    now, rows = [], 0
    for message in messages:
        if rows > WINDOW and message.time > now[-1].time:
            yield Piece(connection, held, now, begin, message.time)
            begin, now, rows = message.time, [], 0
        now.append(message)
        rows += 1 + len(message.points)
    yield Piece(connection, held, now, begin, end)


class Sample:
    """All pieces, or a random part of them that the seed decides. Whoever has the seed can choose
    the same ones again."""

    def __init__(self, seed, rows, count, seconds):
        self.seed = seed
        most = max(AT_LEAST, PER_SECOND * seconds)
        self.share = min(1.0, most / max(1, rows + PIECE * count))

    @property
    def whole(self):
        return self.share == 1

    def number(self, *names):
        """A number from 0 to 1 that is always the same for the same names."""
        text = ":".join(map(str, (self.seed, *names)))
        return int.from_bytes(hashlib.sha256(text.encode()).digest()[:8], "big") / 2**64

    def has(self, *names):
        return self.whole or self.number(*names) < self.share


def periods(rows):
    """The time that each file of the writer covers."""
    found, begin = {}, 0
    for row in rows:
        found[row["file"]] = begin, row["until_ns"]
        begin = row["until_ns"]
    return found


def compare(search, sessions, site, written, times, gone, place, *, seed=0, seconds=0, rows=0):
    """Look up every message, or a sample of them, and return the tally. `sessions` are all rows of
    the search for sessions, `written` is the book, `times` has the time of each file, and `gone`
    says what is missing on purpose. `rows` is how many messages and points there are."""
    tally = Tally()
    held, left, _ = recorder_sessions.match(written.connections, sessions, gone.files)
    of = collections.defaultdict(list)
    for one in held:
        of[one.connection.number].append(one)
    speaking = {one.number: one for one in written.connections if one.protocol in RELATIONS}
    active = collections.defaultdict(list)
    for connection in speaking.values():
        for file in connection.files:
            active[file].append(connection)
    count = sum(map(len, active.values()))
    sample = Sample(seed, rows, count, seconds)
    compared = 0
    for file, connections in sorted(active.items()):
        chosen = [one for one in connections if sample.has(one.number, file)]
        messages = written.messages(file) if chosen else {}
        compared += len(chosen)
        for one in chosen:
            told = messages.get(one.number, ())
            for piece in pieces(one, of[one.number], told, file, times[file]):
                Comparison(search, piece, site, place, gone, tally).run()
    looked = _elsewhere(search, [*held, *left], sample, tally)
    tally.compared = dict(
        sample=not sample.whole,
        share=round(sample.share, 6),
        pieces=compared,
        share_of_ids=round(tally.ids.share, 6),
        of_pieces=count,
        seed=seed,
        **looked,
    )
    return tally


def _elsewhere(search, sessions, sample, tally):
    """Look for messages where nobody sent any: in all other connections, and of another protocol
    in those of the three. Return how many sessions that were."""
    asked = collections.defaultdict(list)
    for one in sessions:
        row, own = (one.row, one.connection.protocol) if hasattr(one, "row") else (one, None)
        if row["transport"] == "tcp":
            for name in dict.fromkeys(chain(*RELATIONS.values())):
                if name not in RELATIONS.get(own, ()):
                    asked[row["session"]].append(name)
    chosen = sorted(asked, key=lambda name: sample.number("other", name))[:OTHERS]
    # Nobody has decoded most of these, and the search says so.
    apart = Search(search.call, search.snapshot)
    for name in dict.fromkeys(chain(*RELATIONS.values())):
        those = [session for session in chosen if name in asked[session]]
        for at in range(0, len(those), TOGETHER):
            found = apart.rows(name, sessions=those[at : at + TOGETHER])
            for row in found:
                name = row.get("protocol") or "modbus", ELSEWHERE
                tally.add(tally.messages, name, "unexpected")
    search.counted += apart.counted
    search.given += apart.given
    return dict(other_sessions=len(chosen), of_other_sessions=len(asked))


class Seen:
    """The rows of one message."""

    def __init__(self):
        # Of a request with its reply, or of one of them alone. Only Modbus has them.
        self.exchanges = []
        # By the number of the point.
        self.points = collections.defaultdict(list)

    @property
    def heads(self):
        """The rows that speak of the message as a whole."""
        return self.exchanges or [row for _, rows in sorted(self.points.items()) for row in rows]

    def copies(self):
        if self.exchanges:
            return len(self.exchanges)
        return min(map(len, self.points.values()))


def _sender(end):
    return end and (end["address"], end["port"])


# Where the rows are that cannot be of any message, because they do not say of which one.
STRAY = None, -OPEN, None


def gather(protocol, rows, client):
    """The rows of each message of a connection, by who sent it, when, and where it is in the
    packet. `rows` has those of each relation."""
    found = collections.defaultdict(Seen)

    def add(row, sender, time, offset=None):
        ordinal = row["ordinal"]
        if time is None or type(ordinal) is not int or ordinal < 0:
            stray = found[STRAY].points
            stray[len(stray)].append(row)
        else:
            found[sender, int(time), offset].points[ordinal].append(row)

    for row in rows.get("points", ()):
        add(row, _sender(row["source"]), row["time_ns"], row["offset"])
    for row in rows.get("exchanges", ()):
        halves = dict(request="client", response="server")
        times = {side: row[side + "_time_ns"] for side in halves}
        known = [side for side, time in times.items() if time is not None]
        for side in known:
            found[_sender(row[halves[side]]), int(times[side]), None].exchanges.append(row)
        if not known:
            found[STRAY].exchanges.append(row)
    for row in rows.get("items", ()):
        # A row of one register does not name the client.
        side = "response" if row["operation"] == "read" else "request"
        sender = _sender(row["server"]) if side == "response" else client
        add(row, sender, row[side + "_time_ns"])
    return dict(found)


class Comparison:
    """One piece as it was sent, held against what was found."""

    def __init__(self, search, piece, site, place, lost, tally):
        self.search, self.piece, self.site = search, piece, site
        self.place, self.lost, self.tally = place, lost, tally
        self.connection = piece.connection
        self.seen, self.looked, self.names = {}, {}, recorder_names.Names()
        self.versions = {
            one.row["session"]: site.versions.get(one.row["input"], (None, None))
            for one in piece.held
        }

    def key(self, message):
        """`message` can be the other half of one, too."""
        offset = None if self.connection.protocol == "modbus" else message.offset
        return self.connection.ends[message.side], message.time, offset

    def run(self):
        if self.piece.held:
            sessions = [one.row["session"] for one in self.piece.held]
            rows = {}
            for name in RELATIONS[self.connection.protocol]:
                found = self.search.rows(name, *self.piece.window(), sessions=sessions)
                rows[name] = [self._members(name, row) for row in found]
                self.looked[name] = self.search.looked
            self.seen = gather(self.connection.protocol, rows, self.connection.ends[0])
        left = dict(self.seen)
        for message in self.piece.messages:
            one = left.pop(self.key(message), None)
            if self.lost.gone(message):
                self._none(message, "lost_on_purpose")
                if one:
                    # Whatever is found of it is something that nobody sent.
                    self._unexpected(one)
            elif one is None:
                whole = self.lost.whole(message)
                self._none(message, "missing" if whole else "lost_on_purpose")
            else:
                self._message(message, one)
        for (_, time, _), one in left.items():
            if time == -OPEN or self.piece.has(time):
                self._unexpected(one)

    def _members(self, relation, row):
        """The row, with None for each member that it lacks. One more or less is a fault."""
        wanted = recorder_rows.members(relation)
        if other := wanted ^ row.keys() - {"part"}:
            name = self.connection.protocol, "any"
            self.tally.add(self.tally.messages, name, "wrong_value", min(other))
        return dict.fromkeys(wanted) | row

    def _none(self, message, verdict):
        name, place = (message.protocol, message.kind), message.begin
        self.tally.add(self.tally.messages, name, verdict, place=place)
        if message.points:
            count = len(message.points)
            self.tally.add(self.tally.points, name, verdict, count=count, place=place)
        self._certain(message, None)

    def _unexpected(self, one):
        name = self.connection.protocol, "nobody_sent_it"
        places = [self.place(row) for rows in one.points.values() for row in rows]
        place = min((place for place in places if place), default=None)
        self.tally.add(self.tally.messages, name, "unexpected", count=one.copies(), place=place)
        if places:
            self.tally.add(self.tally.points, name, "unexpected", count=len(places), place=place)

    def _certain(self, message, verdict):
        """Count the pairs that are certain, and those that have to be: both halves came, nothing
        was missing before them, and nobody else can belong to them. It is a lower limit, because
        a proof can make a pair certain after a loss."""
        partner = message.partner
        if partner is None or not message.asks or message.ambiguous:
            return
        counts = self.tally.certain[message.protocol]
        latest = max(message.time, partner.time)
        counts["at_least"] += not self.lost.before(self.connection, latest)
        counts["found"] += verdict == "right"

    def _message(self, message, one):
        name, place = (message.protocol, message.kind), message.begin
        before = self.piece.before(place[0])
        found, points = [("right", None)], {}
        if not one.exchanges and self.connection.protocol == "modbus":
            # Its points have rows, and it has none itself.
            found.append(("missing", "exchange"))
        for ordinal, row in [(None, row) for row in one.exchanges] + [
            (ordinal, row) for ordinal, rows in one.points.items() for row in rows
        ]:
            whole, point = self._row(message, row, ordinal, before)
            if ordinal is None or self.connection.protocol != "modbus":
                found += whole
            points.setdefault(ordinal, []).extend([*whole, *point])
        # A row of an exchange is that of the request, and comes again for its reply.
        mine = [row for row in one.exchanges[:1] if (row["role"] == "request") == message.asks]
        for row in (*mine, *(rows[0] for rows in one.points.values())):
            if self.tally.ids.again(str(row["id"])):
                found.append(("wrong_value", "id"))
        verdict, field = max(found, key=lambda each: RANK[each[0]])
        self.tally.add(self.tally.messages, name, verdict, field, place=place)
        self._certain(message, verdict)
        if one.copies() > 1:
            more = one.copies() - 1
            self.tally.add(self.tally.messages, name, "duplicated", count=more, place=place)
        self._points(message, one, points, "right" if verdict in FAULTS else verdict)

    def _row(self, message, row, ordinal, before):
        """What is wrong with one row: with what it says of the message, and of its point."""
        partner = message.partner
        time = row["response_time_ns" if asking(message) else "request_time_ns"]
        known = time is None or partner is not None and time == str(partner.time)
        point = None
        if ordinal is not None and ordinal < len(message.points):
            point = message.points[ordinal]
        told = Told(
            *(row, message, partner if known and time else None, self.connection.ends, before),
            *(self.site, self.place(row) if "frame" in row else None),
            *(self.looked[recorder_rows.relation(row)], point, ordinal),
            version=self.versions.get(row["session"], (None, None)),
        )
        verdict = self._claim(message, row, bool(point and point.status))
        whole, of_point = [verdict], []
        if ordinal is None or point:
            for fault in recorder_rows.differences(told, pair=known):
                mine = fault[1] in recorder_rows.OF_POINT and ordinal is not None
                (of_point if mine else whole).append(fault)
            if known:
                whole += [("wrong_value", name) for name in self.names.wrong(told)]
        return whole, of_point

    def _claim(self, message, row, refused):
        partner, other, position = message.partner, None, None
        if partner and row.get("part"):
            # The two halves of a pair can be in two parts of a long connection.
            beside = self.seen.get(self.key(partner))
            other = beside and beside.heads[0]
            before = self.piece.before(partner.begin[0])
            position = partner.nth - before.get(row["session"], 0)
        pair = Pair(message, self.connection, self.lost, refused, other, position)
        return judge(pair, row)

    def _points(self, message, one, verdicts, fine):
        """Count the points. One that is right is as certain as its message, which `fine` says."""
        name, place = (message.protocol, message.kind), message.begin
        add, points = self.tally.add, self.tally.points
        # A packet of a message in several can be missing. Then the rest of it is still true.
        absent = "missing" if self.lost.whole(message) else "lost_on_purpose"
        for ordinal in range(len(message.points)):
            rows = one.points.get(ordinal, ())
            if not rows:
                add(points, name, absent, place=place)
                continue
            verdict, field = max(verdicts[ordinal], key=lambda each: RANK[each[0]])
            if verdict not in FAULTS:
                verdict, field = fine, None
            add(points, name, verdict, field, place=place)
            if len(rows) > 1:
                add(points, name, "duplicated", count=len(rows) - 1, place=place)
        for ordinal, rows in one.points.items():
            if ordinal >= len(message.points):
                add(points, name, "unexpected", count=len(rows), place=self.place(rows[0]))
