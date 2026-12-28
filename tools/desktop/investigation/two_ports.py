"""Signs that two interfaces are the two directions of one line, or that the same traffic was
recorded twice. They are hints for people (ADR 0009). Nothing is joined or left out for them."""

from collections import Counter, defaultdict
from statistics import median

from .recorder import LINE_SCHEMA, MAX_TOLERANCE

SECOND = 10**9
# So many connections are compared. A sign shows in the first ones as well.
MOST = 50_000
# So many with the same two ends.
ALIKE = 32
SHOWN = 8
# Of ten connections so many have to fit.
ENOUGH = 9
# Copies of one connection begin and end at nearly the same time.
TOGETHER = SECOND


def _span(row):
    first, last = row["first_timestamp_ns"], row["last_timestamp_ns"]
    return None if first is None or last is None else (int(first), int(last))


def _apart(one, other):
    """How long after the end of one the other begins. Nothing if a time is not known."""
    a, b = _span(one), _span(other)
    return 0 if None in (a, b) else max(0, a[0] - b[1], b[0] - a[1])


def _ends(row):
    return tuple((row[k]["address"], row[k]["port"]) for k in ("initiator", "responder"))


def _packets(row):
    return [int(row["packets"][k]) for k in ("initiator", "responder")]


def _marks(row):
    return tuple(row["scope"]["vlans"])


class Signs:
    """Sees each session of the selected captures, like `LeftOut`."""

    def __init__(self, inputs):
        # A line that is declared has both directions, and what one lacks there is lost.
        self.headers = {key: (data.get("declared") or {}).get("header") for key, data in inputs}
        self.lines = {
            (key, line["id"])
            for key, header in self.headers.items()
            for line in (header or {}).get("lines", ())
        }
        # Connections with both directions on a port, and with one. Of those `seen` were compared.
        self.whole, self.half, self.seen = Counter(), Counter(), Counter()
        self.halves = defaultdict(list)
        self.known, self.twice = defaultdict(list), []
        self.count = 0

    def session(self, key, session, row):
        if row["transport"] != "tcp":
            return
        scope = row["scope"]
        # A computer that records all its devices numbers them in the packets.
        port = key, scope["section"], scope["interface"], scope["link_interface"]
        sent, got = _packets(row)
        if sent + got < 2:
            return  # Nobody answers a call to a computer that is not there.
        joined = (key, scope["interface"]) in self.lines
        if not joined:
            (self.whole if got else self.half)[port] += 1
        if self.count >= MOST:
            return
        self.count += 1
        ends, path = _ends(row), tuple(scope["tunnel_path"])
        if not got and not joined and len(self.halves[path, ends]) < ALIKE:
            self.halves[path, ends].append((port, row))
            self.seen[port] += 1
        same = self.known[path, frozenset(ends)]
        for other in same:
            if _marks(other) != _marks(row) and self._copy(other, row):
                self.twice.append((other, row))
                break
        if len(same) < ALIKE:
            same.append(row)

    @staticmethod
    def _copy(one, other):
        """Whether two connections look like one that was recorded twice. A copy can lack packets,
        but it has the same direction, time and size."""
        a, b = _span(one), _span(other)
        if None in (a, b) or any(abs(x - y) > TOGETHER for x, y in zip(a, b, strict=True)):
            return False
        sizes = [dict(zip(_ends(row), _packets(row), strict=True)) for row in (one, other)]
        return all(
            bool(n) == bool(sizes[1][end]) and 10 * abs(n - sizes[1][end]) <= max(n, sizes[1][end])
            for end, n in sizes[0].items()
        )

    def _fits(self):
        """For two ports the connections whose directions they share."""
        found = defaultdict(list)
        for (path, ends), ours in self.halves.items():
            if ends[0] > ends[1]:
                continue  # The other way round it comes up too.
            theirs = self.halves.get((path, ends[::-1]), ())
            for port, row in ours:
                near = {}
                for other, reply in theirs:
                    apart = _apart(row, reply)
                    if other == port or apart > MAX_TOLERANCE * SECOND:
                        continue
                    if other not in near or apart < near[other][0]:
                        near[other] = apart, reply
                for other, (_, reply) in near.items():
                    pair = tuple(sorted((port, other), key=str))
                    found[pair].append({port: row, other: reply})
        return found

    def _port(self, port):
        key, section, interface, link = port
        header = self.headers.get(key) or {}
        names = {one["id"]: one["name"] for one in header.get("interfaces", ())}
        return dict(
            input=key,
            section=section,
            interface=interface,
            link_interface=link,
            name=names.get(interface),
            both_directions=self.whole[port],
            one_direction=self.half[port],
        )

    def _side(self, port):
        """What a description calls this side: the name, if no other interface has it."""
        named = self._port(port)
        header = self.headers.get(port[0]) or {}
        same = [one for one in header.get("interfaces", ()) if one["name"] == named["name"]]
        return named["name"] if named["name"] and len(same) == 1 else port[2]

    def _line(self, ports, pairs):
        """The declaration that would join them."""
        seen = Counter(tuple(_marks(pair[port]) for port in ports) for pair in pairs)
        taken = [set(), set()]
        vlans = []
        # Equal marks belong together without a word, so they come first.
        for marks in sorted(seen, key=lambda pair: (pair[0] != pair[1], -seen[pair], pair)):
            if any(mark in known for mark, known in zip(marks, taken, strict=True)):
                continue
            for mark, known in zip(marks, taken, strict=True):
                known.add(mark)
            if marks[0] != marks[1]:
                vlans.append([list(mark) for mark in marks])
        begins = [[_span(pair[port]) for port in ports] for pair in pairs]
        apart = [abs(a[0] - b[0]) for a, b in begins if None not in (a, b)]
        # Twice as much as it looks like, because few connections tell little about two clocks.
        seconds = 2 * -(-int(median(apart) if apart else 0) // SECOND)
        line = dict(vlans=vlans, tolerance_seconds=min(MAX_TOLERANCE, max(10, seconds)))
        if ports[0][0] != ports[1][0]:
            # Two captures. Their files need names that say which is which.
            sides = ["first", "second"]
            return dict(
                schema=LINE_SCHEMA,
                files="{first|second}_{n}.pcapng",
                line=dict(sides=sides) | line,
            )
        sides = [self._side(port) for port in ports]
        return dict(schema=LINE_SCHEMA, line=dict(sides=sides) | line)

    def result(self):
        """The hints, or nothing."""
        lines, fits = [], self._fits()
        for ports, pairs in sorted(fits.items(), key=lambda item: (-len(item[1]), str(item[0]))):
            count, whole = len(pairs), sum(self.whole[port] for port in ports)
            halves = min(self.seen[port] for port in ports)
            # One port that hears both directions of other connections is no side of a line.
            if 10 * count < ENOUGH * halves or 10 * whole > count:
                continue
            lines.append((ports, count, pairs))
        often = Counter(port for ports, _, _ in lines for port in ports)
        told = {port for ports, _, _ in lines for port in ports}
        found = dict(
            lines=[
                dict(
                    ports=[self._port(port) for port in ports],
                    connections=count,
                    # Equal addresses exist on several lines. Then only a person can tell.
                    only_candidate=all(often[port] == 1 for port in ports),
                    declaration=self._line(ports, pairs),
                )
                for ports, count, pairs in lines[:SHOWN]
            ],
            one_way=[
                self._port(port)
                for port in sorted(self.half, key=str)
                if port not in told and not self.whole[port]
            ][:SHOWN],
            twice=self._twice(),
        )
        found = {name: rows for name, rows in found.items() if rows}
        return dict(found, compared=self.count) if found else None

    def _twice(self):
        kinds = defaultdict(list)
        for one, other in self.twice:
            kinds[tuple(sorted((_marks(one), _marks(other))))].append((one, other))
        return [
            dict(
                vlans=[list(mark) for mark in marks],
                connections=len(pairs),
                examples=[[row["identity"] for row in pair] for pair in pairs[:SHOWN]],
            )
            for marks, pairs in sorted(kinds.items(), key=lambda item: -len(item[1]))[:SHOWN]
        ]
