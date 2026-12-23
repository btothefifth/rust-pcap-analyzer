"""Clock placement, coverage and pairwise matching of observations from separate sensors."""

import re
import time
from bisect import bisect_left, bisect_right
from collections import defaultdict
from itertools import combinations
from typing import NamedTuple

from . import views
from .common import Problem, canonical, check_cancel, checked, digest, need

CLOCK = "pcap-evidence.clock-model.v1"
PROFILE = "pcap-evidence.correlation-profile.v1"
RESULT = "pcap-evidence.sensor-correlation.v1"
BASES = ("session", "ip_packet_exact", "transport_segment", "modbus_message")
MAX_WINDOW = 86_400_000_000_000
MAX_OBSERVATIONS = 200_000
MAX_TIME_MS = 120_000
# Saved groups follow this order: what needs attention comes first.
STATUSES = (
    "contradictory",
    "partial_visibility",
    "no_candidate",
    "ambiguous",
    "time_unresolved",
    "clock_unknown",
    "candidate",
)


class Budget:
    """Stop the whole comparison at a limit. Never return the part that was finished."""

    def __init__(self, flag):
        self.flag = flag
        self.deadline = time.monotonic_ns() + MAX_TIME_MS * 1_000_000
        self.observations = 0

    def check(self):
        check_cancel(self.flag)
        if time.monotonic_ns() > self.deadline:
            exceeded("time_ms", MAX_TIME_MS)

    def retain(self):
        self.observations += 1
        if self.observations > MAX_OBSERVATIONS:
            exceeded("observations", MAX_OBSERVATIONS)
        if self.observations % 256 == 0:
            self.check()


def exceeded(field, limit):
    raise Problem("correlation_limit", field, "reduce_input", limit=limit)


class Spans:
    """A set of closed integer intervals. One without bounds touches every interval."""

    def __init__(self):
        self.items = []
        self.merged = []
        self.unbounded = False

    def add(self, bounds):
        if bounds is None:
            self.unbounded = True
        elif bounds[0] <= bounds[1]:
            self.items.append(bounds)

    def spans(self):
        """The merged intervals, in order."""
        if self.items:
            spans = []
            for low, high in sorted([*self.merged, *self.items]):
                if spans and low <= spans[-1][1] + 1:
                    spans[-1] = spans[-1][0], max(high, spans[-1][1])
                else:
                    spans.append((low, high))
            self.merged, self.items = spans, []
        return self.merged

    def _find(self, low, high):
        spans = self.spans()
        at = bisect_left(spans, low, key=lambda span: span[1])
        return spans[at] if at < len(spans) and spans[at][0] <= high else None

    def touch(self, low, high):
        return self.unbounded or self._find(low, high) is not None

    def contain(self, low, high):
        found = self._find(low, high)
        return found is not None and found[0] <= low and high <= found[1]


class Clock:
    """Turn raw nanoseconds into reference time, only where the model says it is valid."""

    def __init__(self, doc):
        self.rows = [
            tuple(int(row[k]) for k in ("start_ns", "end_ns", "offset_ns", "uncertainty_ns"))
            for row in doc["intervals"]
        ]
        self.starts = [row[0] for row in self.rows]
        self.uncertainty = max(row[3] for row in self.rows)

    def place(self, first, last):
        """Bounds for everything in [first, last], which one unbroken run must cover."""
        i = bisect_right(self.starts, first) - 1
        lows, highs, used = [], [], []
        while 0 <= i < len(self.rows):
            start, end, offset, error = self.rows[i]
            if not start <= first < end:
                break
            lows.append(first + offset - error)
            highs.append(min(last, end - 1) + offset + error)
            used.append(i)
            if last < end:
                return min(lows), max(highs), used
            first, i = end, i + 1
        return None

    def recorded(self, first, last):
        """The reference time that surely lies between two raw times of a running sensor."""
        opening = closing = None
        for start, end, offset, error in self.rows:
            low, high = max(first, start), min(last, end - 1)
            if low > high:
                continue
            if closing is None or closing[0] != start:
                if closing:
                    yield opening, closing[1]
                opening = low + offset + error
            closing = end, high + offset - error
        if closing:
            yield opening, closing[1]


def number(value):
    need(
        isinstance(value, str)
        and re.fullmatch(r"0|-?[1-9][0-9]{0,38}", value)
        and -(2**127) <= int(value) < 2**127,
        "nanoseconds",
    )
    return int(value)


def _name(value):
    need(
        isinstance(value, str)
        and 0 < len(value) <= 256
        and value.strip() == value
        and value.isprintable(),
        "name",
    )
    return value


def _clocks(clocks, points, reference):
    need(isinstance(clocks, list) and len(clocks) <= len(points), "clocks")
    models = {}
    for doc in clocks:
        need(
            isinstance(doc, dict)
            and doc.keys() == {"schema", "capture_point", "reference", "intervals"}
            and doc["schema"] == CLOCK
            and doc["reference"] == reference,
            "clock",
        )
        point = _name(doc["capture_point"])
        need(point in points and point not in models, "clock")
        intervals = doc["intervals"]
        need(isinstance(intervals, list) and 1 <= len(intervals) <= 256, "intervals")
        previous = None
        for row in intervals:
            need(
                isinstance(row, dict)
                and row.keys() == {"start_ns", "end_ns", "offset_ns", "uncertainty_ns", "basis"},
                "interval",
            )
            start, end = number(row["start_ns"]), number(row["end_ns"])
            need(
                (previous is None or previous <= start)
                and start < end
                and number(row["uncertainty_ns"]) >= 0,
                "validity",
            )
            need(number(row["offset_ns"]) == 0 or point != reference, "reference_offset")
            _name(row["basis"])
            previous = end
        models[point] = doc
    return models


class Plan:
    """One validated request. The order of inputs and equivalences changes nothing."""

    def __init__(self, profile, clocks, entries):
        fields = {
            "schema",
            "inputs",
            "basis",
            "reference",
            "window_ns",
            "candidates",
            "scope_equivalences",
        }
        need(
            isinstance(profile, dict)
            and profile.keys() - {"selection"} == fields
            and profile["schema"] == PROFILE
            and profile["basis"] in BASES,
            "profile",
        )
        ids = profile["inputs"]
        need(
            isinstance(ids, list)
            and 2 <= len(ids) <= 8
            and all(checked(k) in entries for k in ids)
            and len(set(ids)) == len(ids),
            "inputs",
        )
        points = {_name(entries[k]["capture_point"]) for k in ids}
        self.reference = _name(profile["reference"])
        need(len(points) == len(ids) and self.reference in points, "capture_point")
        self.window = number(profile["window_ns"])
        need(0 <= self.window <= MAX_WINDOW, "window_ns")
        self.shown = profile["candidates"]
        need(type(self.shown) is int and 1 <= self.shown <= 256, "candidates")
        self.basis = profile["basis"]
        self.scopes = self._scopes(profile["scope_equivalences"], points)
        docs = _clocks(clocks, points, self.reference)
        self.clocks = {point: Clock(doc) for point, doc in docs.items()}
        self.documents = [docs[point] for point in sorted(docs)]
        self.profile = dict(
            profile,
            inputs=sorted(ids),
            scope_equivalences=sorted(profile["scope_equivalences"], key=canonical),
        )
        selection = profile.get("selection", {})
        need(isinstance(selection, dict) and selection.keys() <= {"tuple", "time_ns"}, "selection")
        self.range = views.Filters(selection).window
        self.addresses = views.Filters({k: v for k, v in selection.items() if k == "tuple"})
        # Matches of a selected observation, and the matches of those, stay in view.
        error = max((clock.uncertainty for clock in self.clocks.values()), default=0)
        self.margin = 2 * self.window + 4 * error

    @staticmethod
    def _scopes(aliases, points):
        need(isinstance(aliases, list) and len(aliases) <= 256, "scope_equivalences")
        scopes = {}
        for i, group in enumerate(aliases):
            need(isinstance(group, dict) and 2 <= len(group) and group.keys() <= points, "scope")
            for point, scope in group.items():
                need(
                    isinstance(scope, dict)
                    and scope.keys()
                    == {"interface", "link_interface", "section", "vlans", "tunnel_path"},
                    "scope",
                )
                key = point, digest(scope)
                need(key not in scopes, "duplicate_scope")
                scopes[key] = i
        return scopes

    def selects(self, bounds, margin=0):
        """Time without a place in the reference clock is never outside the selection."""
        if self.range is None or bounds is None:
            return True
        return bounds[0] < self.range[1] + margin and bounds[1] >= self.range[0] - margin


class Observation:
    """One packet, message or session at one sensor."""

    __slots__ = (
        "bounds",
        "content",
        "count",
        "detail",
        "intervals",
        "issue",
        "key",
        "packets",
        "position",
        "session",
    )

    def __init__(
        self, session, key, content, packets, placed, *, position=None, count=None, detail=()
    ):
        self.session = session
        # Conversation, direction, and the name and value of each field of the basis.
        self.key = key
        self.content = content
        self.packets = packets
        self.count = len(packets) if count is None else count
        # Earliest and latest reference time, or the issue which prevents them.
        self.bounds, self.intervals, self.issue = placed
        # Sequence number and length for TCP payload. True for a datagram, which has neither.
        self.position = position
        self.detail = detail


class View:
    """What one sensor recorded, and what it cannot answer for."""

    def __init__(self, point, clock):
        self.point = point
        self.clock = clock
        self.sessions = {}
        self.observations = []
        self.coverage = Spans()
        # Packets this basis could not compare, by conversation, direction, hosts or None.
        self.blocked = defaultdict(Spans)
        self.unreplayed = defaultdict(Spans)
        self.dropped = False

    def index(self):
        """Look up the finished sessions by conversation and by endpoints."""
        self.seen = defaultdict(Spans)
        for session in self.sessions.values():
            self.seen[session.conversation].add(session.bounds)
        self.endpoints = {session.endpoints for session in self.sessions.values()}
        self.compared = {row.key[0] for row in self.observations}


class Group(NamedTuple):
    status: str
    points: tuple
    sides: tuple
    missing: str | None = None
    visibility: str | None = None
    reasons: tuple = ()

    def order(self):
        rows = [row for side in self.sides for row in side]
        low = min((row.bounds[0] for row in rows if row.bounds), default=0)
        return (
            STATUSES.index(self.status),
            low,
            min(row.packets[0][:2] for row in rows),
            self.points,
        )


def _overlap(a, b):
    return (b[0] - a[0]) % 2**32 < a[1] or (a[0] - b[0]) % 2**32 < b[1]


class _Loose:
    """Unmatched payload at one sensor: TCP by its place in the stream, UDP by its time."""

    def __init__(self, observations):
        self.stream = defaultdict(list)
        self.datagrams = defaultdict(Spans)
        for row in observations:
            if row.position is True:
                self.datagrams[row.key[:2]].add(row.bounds)
            elif row.position:
                for key in self._keys(row):
                    self.stream[key].append(row.position)

    @staticmethod
    def _keys(row):
        start, size = row.position
        for block in range(start >> 10, ((start + size - 1) >> 10) + 1):
            yield *row.key[:2], block % 2**22

    def replaces(self, row, window):
        """Does this sensor hold something else where `row` should have been?"""
        if row.position is True:
            spans = self.datagrams.get(row.key[:2])
            return bool(spans) and spans.touch(row.bounds[0] - window, row.bounds[1] + window)
        return bool(row.position) and any(
            _overlap(row.position, other)
            for key in self._keys(row)
            for other in self.stream.get(key, ())
        )


def _clusters(left, right, window):
    """Join what one observation could match, and what those matches could match in turn.

    Two observations at the same sensor are joined only through one at the other. An
    observation without a time could match any at the other sensor.
    """
    rows = [*left, *right]
    side_of = [0] * len(left) + [1] * len(right)
    parent = list(range(len(rows)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    reach = [], []
    timed = [i for i, row in enumerate(rows) if row.bounds]
    for i in sorted(timed, key=lambda i: rows[i].bounds):
        (low, high), side = rows[i].bounds, side_of[i]
        near = [item for item in reach[1 - side] if item[1] + window >= low]
        for j, _ in near:
            parent[find(j)] = find(i)
        # All of them belong to one cluster now, so the furthest end stands for the rest.
        reach[1 - side][:] = [(i, max(end for _, end in near))] if near else []
        reach[side].append((i, high))
    for side in (0, 1):
        untimed = [i for i, row in enumerate(rows) if side_of[i] == side and not row.bounds]
        facing = [i for i in range(len(rows)) if side_of[i] != side]
        if untimed and facing:
            for i in (*untimed, *facing):
                parent[find(i)] = find(facing[0])
    clusters = defaultdict(lambda: ([], []))
    for i, row in enumerate(rows):
        clusters[find(i)][side_of[i]].append(row)
    return clusters.values()


def _status(left, right):
    issues = {row.issue for row in (*left, *right)}
    for issue in ("clock_unknown", "time_unresolved"):
        if issue in issues:
            return issue
    if len(left) > 1 or len(right) > 1:
        return "ambiguous"
    return "candidate" if left[0].content == right[0].content else "contradictory"


def _absence(row, here, there, plan, loose, unmatched):
    """The status of an observation without a match, and what the other sensor can say of it."""
    session = here.sessions[row.session]
    issue = "clock_unknown" if there.clock is None else row.issue
    if issue:
        return issue, "interval_not_covered", (issue,)
    low, high = row.bounds[0] - plan.window, row.bounds[1] + plan.window
    keys = None, session.hosts, session.conversation, row.key[:2]

    def touched(spans):
        return any(key in spans and spans[key].touch(low, high) for key in keys)

    seen = there.seen.get(session.conversation)
    complete = there.coverage.contain(low, high)
    limits = dict(
        outside_capture=not complete,
        uncompared_packets=touched(there.blocked),
        session_not_replayed=touched(there.unreplayed),
        other_copy_recorded=loose.replaces(row, plan.window),
        nothing_matched_in_conversation=session.conversation in unmatched,
        endpoints_in_other_scope=seen is None and session.endpoints in there.endpoints,
        drops_reported=there.dropped,
    )
    reasons = tuple(name for name, holds in limits.items() if holds)
    if not reasons:
        visibility = "not_observed_in_covered_interval"
    elif complete or there.coverage.touch(low, high):
        visibility = "interval_partly_covered"
    else:
        visibility = "interval_not_covered"
    known = seen is not None and (
        session.bounds is None
        or seen.touch(session.bounds[0] - plan.window, session.bounds[1] + plan.window)
    )
    return "partial_visibility" if known else "no_candidate", visibility, reasons


def _pair(plan, here, there, budget):
    points = here.point, there.point
    buckets = defaultdict(lambda: ([], []))
    for side, view in enumerate((here, there)):
        for row in view.observations:
            buckets[row.key][side].append(row)
    matched, alone = set(), ([], [])
    for i, (key, (left, right)) in enumerate(buckets.items()):
        if i % 256 == 0:
            budget.check()
        for sides in _clusters(left, right, plan.window):
            if not all(sides):
                alone[not sides[0]].extend(sides[0] or sides[1])
                continue
            matched.add(key[0])
            if any(plan.selects(row.bounds) for side in sides for row in side):
                yield Group(_status(*sides), points, sides)
    loose = _Loose(alone[0]), _Loose(alone[1])
    for side, (view, other) in enumerate(((here, there), (there, here))):
        unmatched = other.compared - matched
        for i, row in enumerate(alone[side]):
            if i % 256 == 0:
                budget.check()
            if plan.selects(row.bounds):
                status, visibility, reasons = _absence(
                    row, view, other, plan, loose[1 - side], unmatched
                )
                sides = ([], [row]) if side else ([row], [])
                yield Group(status, points, sides, other.point, visibility, reasons)


def compare(plan, sensors, budget):
    """Every group once for each pair of sensors, in the order it is saved."""
    pairs = combinations(sorted(sensors, key=lambda view: view.point), 2)
    return sorted((g for pair in pairs for g in _pair(plan, *pair, budget)), key=Group.order)
