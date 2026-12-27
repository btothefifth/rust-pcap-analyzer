"""Match what another tool recorded to local sessions.

A pair shares its transport, both endpoints in either order, the VLANs when the record states them,
and some time. Packet counts and first and last packet times then decide `matched` or
`different`. Several records can describe one session, and one record several sessions, when they
follow each other in time. Anything less certain is `not_comparable` with its reason.
"""

from bisect import bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from ipaddress import ip_address
from itertools import accumulate, pairwise

from tools.desktop.investigation import health, quality_frames, semantic_search, sensor_observations
from tools.desktop.investigation.common import MAX_BYTES, Problem, canonical
from tools.evidence.containers import Reader, unix_ns

PAIRS = 500_000
# The index puts these packets in no session: their connection had closed, or their sequence number
# fits none. Other tools count them with the connection between the same endpoints.
UNPLACED = {
    "closed_generation_requires_syn",
    "conflicting_syn_for_generation",
    "sequence_outside_known_generations",
}


def _address(text):
    # Zeek prints an IPv4-mapped IPv6 address as IPv4.
    address = ip_address(text)
    return getattr(address, "ipv4_mapped", None) or address


def _end(endpoint):
    return _address(endpoint["address"]).packed, endpoint["port"]


def _integer(value):
    return None if value is None else int(value)


class Session:
    """One local session, with the values a record is compared on."""

    def __init__(self, key, data, row):
        self.input = key
        self.data = data
        self.row = row
        self.point = canonical(data["entry"]["capture_point"])
        timed = row["packets_without_timestamp"] == "0"
        self.first = _integer(row["first_timestamp_ns"]) if timed else None
        self.last = _integer(row["last_timestamp_ns"]) if timed else None
        # A priority tag has VLAN 0, which neither tool records.
        self.vlans = set(row["scope"]["vlans"]) - {0}
        self.packets = {side: int(n) for side, n in row["packets"].items()}
        self.ambiguous = int(row["ambiguous_frames"])

    @property
    def timed(self):
        return None not in (self.first, self.last)

    def keys(self):
        ends = frozenset(_end(self.row[side]) for side in ("initiator", "responder"))
        return self.row["transport"], ends


def _ordered(sessions):
    return sorted(sessions, key=lambda s: (s.first or 0, s.row["identity"]))


def _unplaced_packets(data):
    """The endpoints, VLANs and time of each TCP packet that fits no connection."""
    for obj in data["objects"]:
        if obj["status"] == "gap":
            continue
        _, _, parts = quality_frames._artifacts(data, obj)
        rows = quality_frames._lines(parts["unassigned-frames.ndjson"], "unassigned-frame")
        frames = {int(row["frame"]) for row in rows if row["reason"] in UNPLACED}
        if not frames:
            continue
        with (data["directory"] / "sources" / f"{obj['member']}.pcap").open("rb") as stream:
            for p in Reader(stream, packet_limit=MAX_BYTES, interface_limit=16384).packets():
                if p.frame not in frames:
                    continue
                outer = sensor_observations._outer(p)
                time = unix_ns(p.ticks, p.resolution, p.offset)
                if outer is None or time is None or outer.protocol != sensor_observations.TCP:
                    continue
                ports = [int.from_bytes(outer.data[outer.size + n :][:2], "big") for n in (0, 2)]
                ends = zip((outer.source, outer.destination), ports, strict=True)
                yield ("tcp", frozenset(ends)), set(outer.vlans) - {0}, int(time)


def _count_unplaced(data, sessions):
    """Add each unplaced packet to the last session that had begun between its endpoints."""
    known = defaultdict(list)
    for session in sessions:
        if session.timed and not session.row["scope"]["tunnel_path"]:
            known[session.keys()].append(session)
    for key, vlans, time in _unplaced_packets(data):
        begun = [s for s in known[key] if s.vlans == vlans and s.first <= time]
        if begun:
            max(begun, key=lambda s: s.first).ambiguous += 1


class _Bucket:
    """Sessions between the same endpoints at one capture point, searchable by time."""

    def __init__(self):
        self.timed = []
        self.untimed = []

    def close(self):
        self.timed.sort(key=lambda s: (s.first, s.last))
        self.starts = [s.first for s in self.timed]
        self.ends = list(accumulate((s.last for s in self.timed), max))

    def near(self, low, high):
        found = list(self.untimed)
        n = bisect_right(self.starts, high)
        while n and self.ends[n - 1] >= low:
            n -= 1
            if self.timed[n].last >= low:
                found.append(self.timed[n])
        return found


@dataclass
class _Traffic:
    """When a capture point has sessions, and where a rotated capture misses a file."""

    spans: list = field(default_factory=list)
    gaps: list = field(default_factory=list)

    def add(self, data, sessions):
        timed = [s for s in sessions if s.timed]
        missing = sorted(o["member"] for o in data["objects"] if o["status"] == "gap")
        edges = [-1, *missing, float("inf")]
        for before, after in pairwise(edges):
            part = [s for s in timed if before < s.row.get("member", 0) < after]
            if part:
                self.spans.append((min(s.first for s in part), max(s.last for s in part)))
        for member in missing:
            early = [s.last for s in timed if s.row["member"] < member]
            late = [s.first for s in timed if s.row["birth_member"] > member]
            self.gaps.append((max(early, default=None), min(late, default=None)))

    def covers(self, low, high, slack):
        return any(first <= low + slack and high - slack <= last for first, last in self.spans)

    def misses(self, low, high):
        return any(
            (first is None or high >= first) and (last is None or low <= last)
            for first, last in self.gaps
        )


class Sessions:
    """The TCP and UDP sessions of some workspace inputs. `others` holds the rest."""

    def __init__(self, inputs):
        self.buckets = defaultdict(dict)
        self.traffic = defaultdict(_Traffic)
        self.all = []
        self.others = []
        self.damaged = {canonical(row["capture_point"]) for row in health.missed(inputs)}
        for key, data in sorted(inputs.items()):
            rows = semantic_search.sessions(data)
            sessions = [Session(key, data, rows[name]) for name in sorted(rows)]
            _count_unplaced(data, sessions)
            point = canonical(data["entry"]["capture_point"])
            self.traffic[point].add(data, sessions)
            for session in sessions:
                if session.row["transport"] not in ("tcp", "udp"):
                    self.others.append(session)
                    continue
                self.all.append(session)
                points = self.buckets[session.keys()]
                points.setdefault(point, _Bucket())
                bucket = points[point]
                (bucket.timed if session.timed else bucket.untimed).append(session)
        for points in self.buckets.values():
            for bucket in points.values():
                bucket.close()

    def lacks(self, point):
        """Whether an input of this capture point is damaged. That of a lost record can be any."""
        return not self.damaged.isdisjoint((point, canonical(None)))

    def at(self, point):
        point = canonical(point)
        return _ordered(s for s in self.all + self.others if s.point == point)

    def points(self, claim):
        """The buckets for a record's endpoints, by capture point."""
        ends = frozenset(map(_end, claim["endpoints"]))
        transports = [claim["transport"]] if claim["transport"] else ["tcp", "udp"]
        found = defaultdict(list)
        for transport in transports:
            for point, bucket in self.buckets.get((transport, ends), {}).items():
                found[point].append(bucket)
        return found


def outside(workspace, inputs):
    """The sessions of current workspace inputs which the snapshot lacks, read at the first call."""
    kept = []

    def sessions():
        if not kept:
            versions = workspace.repo.load()["inputs"]
            known = {*inputs, *(row["input"] for row in health.missed(inputs))}
            others = {k: workspace.repo.examined(k, v) for k, v in versions.items()}
            data = health.Inputs()
            for key in others.keys() - known:
                record, report = others[key]
                if report["state"] == health.INTACT:
                    data[key] = record
                else:
                    data.damaged[key] = report
            kept.append(Sessions(data) if data or data.damaged else None)
        return kept[0]

    return sessions


class _Window:
    """A record's time, widened by its clock precision and the accepted clock difference."""

    def __init__(self, claim, tolerance):
        self.first = int(claim["first_timestamp_ns"])
        self.last = int(claim["last_timestamp_ns"] or self.first)
        self.slack = claim["precision_ns"] - 1 + tolerance
        self.low = self.first - tolerance
        self.high = self.last + self.slack

    def near(self, buckets):
        return [s for bucket in buckets for s in bucket.near(self.low, self.high)]


@dataclass
class Result:
    """What was decided for some records and sessions together."""

    status: str
    reason: str | None = None
    # Indices of the records, and the sessions each of them overlaps.
    pairs: dict = field(default_factory=dict)
    column: str | None = None
    external: dict | None = None
    local: dict | None = None
    differences: list = field(default_factory=list)

    @property
    def sessions(self):
        found = {session: True for near in self.pairs.values() for session in near}
        return _ordered(found)


def _on_vlans(claim, sessions, tolerance=0):
    """The sessions a record can describe by its VLANs."""
    if claim["vlans"] is None:
        return sessions
    stated = set(claim["vlans"]) - {0}
    same = [s for s in sessions if s.vlans == stated]
    if not claim["vlans_merged"]:
        return same
    # Each direction can have its own tag, or none. The record names the tags of both.
    part = [s for s in sessions if s.vlans <= stated]
    if stated != set().union(*(s.vlans for s in part)):
        return same
    whole = all(s.timed for s in part) and not compare([claim], part, tolerance)[2]
    return part if whole or not same else same


def _text(value):
    return None if value is None else str(value)


def _totals(claims, sessions):
    """What the records state together, and what the sessions hold together."""
    counts = [c["packet_count"] for c in claims]
    final = max(claims, key=lambda c: int(c["last_timestamp_ns"] or c["first_timestamp_ns"]))
    external = dict(
        packets=None if None in counts else sum(counts),
        first_timestamp_ns=min((c["first_timestamp_ns"] for c in claims), key=int),
        last_timestamp_ns=final["last_timestamp_ns"],
    )
    local = dict(
        packets=sum(sum(s.packets.values()) for s in sessions),
        ambiguous_packets=sum(s.ambiguous for s in sessions),
        first_timestamp_ns=_text(min(s.first for s in sessions)),
        last_timestamp_ns=_text(max(s.last for s in sessions)),
    )
    return external, local


def _by_endpoint(claims, sessions):
    """Packets sent by each endpoint, or None when a record gives only a total."""
    external, local = defaultdict(int), defaultdict(int)
    for claim in claims:
        ends = [_end(e) for e in claim["endpoints"]]
        if claim["packets"] is None or ends[0] == ends[1]:
            return None
        for end, count in zip(ends, claim["packets"], strict=True):
            external[end] += count
    for session in sessions:
        for side, count in session.packets.items():
            local[_end(session.row[side])] += count
    return external, local


def _named(counts):
    return [
        dict(address=str(ip_address(address)), port=port, packets=count)
        for (address, port), count in sorted(counts.items())
    ]


def compare(claims, sessions, tolerance=0):
    """Totals and differences for records and timed sessions already known to belong together."""
    external, local = _totals(claims, sessions)
    differences = []

    def differs(name, left, right):
        differences.append(dict(field=name, external=left, local=right))

    count = external["packets"]
    if count is not None:
        if not 0 <= count - local["packets"] <= local["ambiguous_packets"]:
            differs("packets", count, local["packets"])
        elif not local["ambiguous_packets"] and (sides := _by_endpoint(claims, sessions)):
            if sides[0] != sides[1]:
                differs("packets_by_endpoint", *map(_named, sides))
    counted = count is not None and not differences
    # The local times leave out packets which can also belong to another session.
    blurred = local["ambiguous_packets"] and (count is None or count > local["packets"])
    slack = max(c["precision_ns"] for c in claims) - 1 + tolerance
    for name in ("first_timestamp_ns", "last_timestamp_ns"):
        if external[name] is None:
            continue
        ahead = int(local[name]) - int(external[name])
        last = name.startswith("last")
        if ahead > slack and last and counted and any(c["end_may_be_early"] for c in claims):
            continue
        if blurred and (ahead < 0 if last else ahead > 0):
            continue
        if not -tolerance <= ahead <= slack:
            differs(name, external[name], local[name])
    return external, local, differences


def _agrees(claim, session, tolerance):
    """Counts and both times are stated and agree, which settles a choice between sessions."""
    stated = claim["packet_count"] is not None and claim["last_timestamp_ns"] is not None
    if claim["vlans"] is not None and set(claim["vlans"]) - {0} != session.vlans:
        return False
    return stated and session.timed and not compare([claim], [session], tolerance)[2]


def _consecutive(spans):
    return all(before[1] <= after[0] for before, after in pairwise(sorted(spans)))


def _one_after_another(sessions):
    """Do they follow each other at one place, or on each VLAN of it?"""
    names = ("interface", "link_interface", "tunnel_path")
    places = {canonical([s.row["scope"][name] for name in names]) for s in sessions}
    vlans = defaultdict(list)
    for s in sessions:
        vlans[canonical(s.row["scope"]["vlans"])].append((s.first, s.last))
    return len(places) == 1 and all(map(_consecutive, vlans.values())), len(vlans)


def _link(claim):
    """What the records of one long Arkime connection share."""
    if claim.get("root") is None:
        return None
    return claim["root"], claim["transport"], frozenset(_end(e) for e in claim["endpoints"])


def _segments(claims):
    """Arkime cuts a long connection into linked records. Each repeats the time of its start."""
    links = {_link(c) for c in claims}
    return len(links) == 1 and None not in links


def _judge(claims, sessions, sources, tolerance):
    if not all(s.timed for s in sessions):
        return Result("not_comparable", "local_time_unknown")
    ordered, vlans = _one_after_another(sessions)
    if not ordered or (vlans > 1 and not all(c["vlans_merged"] for c in claims)):
        return Result("not_comparable", "several_sessions")
    windows = [_Window(c, 0) for c in claims]
    if (
        len(claims) > 1
        and not _segments(claims)
        and not _consecutive((w.first, w.last) for w in windows)
    ):
        return Result("not_comparable", "several_records")
    external, local, differences = compare(claims, sessions, tolerance)
    if differences and vlans > 1 and any(c["vlans"] is None for c in claims):
        # Whether the record includes every VLAN is not stated, and the totals do not say so.
        return Result("not_comparable", "several_sessions")
    reason = None
    if differences:
        low, high = min(w.low for w in windows), max(w.high for w in windows)
        if any(sources.traffic[s.point].misses(low, high) for s in sessions):
            reason = "chain_member_missing"
        elif any(sources.lacks(s.point) for s in sessions):
            reason = "input_damaged"
    return Result(
        "different" if differences else "matched",
        reason,
        external=external,
        local=local,
        differences=differences,
    )


def _miss(sources, elsewhere, claim, point, window, overlapping):
    """The closest miss. `not_found` needs local traffic over the record's whole time."""
    if overlapping:
        return Result("not_found", "vlan_mismatch")
    outside = elsewhere()
    if sources.lacks(point):
        return Result("not_comparable", "input_damaged")
    if point not in sources.traffic:
        known = outside is not None and point in outside.traffic
        if not known and outside is not None and outside.lacks(point):
            return Result("not_comparable", "input_damaged")
        return Result("not_comparable", "outside_snapshot" if known else "capture_not_imported")
    if outside is not None:
        found = window.near(outside.points(claim)[point])
        if _on_vlans(claim, found):
            return Result("not_comparable", "outside_snapshot")
    traffic = sources.traffic[point]
    if traffic.misses(window.low, window.high):
        return Result("not_comparable", "chain_member_missing")
    points = sources.points(claim)
    covered = traffic.covers(window.first, window.last, window.slack)
    status = "not_found" if covered else "not_comparable"
    if point in points:
        return Result(status, "time_mismatch")
    if any(window.near(buckets) for buckets in points.values()):
        return Result(status, "other_capture_point")
    return Result(status, "endpoints_not_found" if covered else "outside_local_traffic")


def _settle(claims, edges, tolerance):
    """Take exact agreements out first, so that a reused port does not blur two connections."""
    owners = defaultdict(list)
    exact = {}
    linked = Counter(_link(claims[n]) for n in edges)
    for n, found in edges.items():
        link = _link(claims[n])
        # The rest of a connection's records can be empty. They stay with the one that is not.
        alone = link is None or linked[link] == 1
        fits = [s for s in found if alone and _agrees(claims[n], s, tolerance)]
        exact[n] = fits
        for session in fits:
            owners[session].append(n)
    settled = {n: fits[0] for n, fits in exact.items() if len(fits) == 1 == len(owners[fits[0]])}
    taken = set(settled.values())
    surplus = {}
    for n, found in edges.items():
        rest = [settled[n]] if n in settled else [s for s in found if s not in taken]
        if found and not rest:
            surplus[n] = found
        edges[n] = rest
    return surplus


def _groups(edges):
    """Records connected through any session they share."""
    users = defaultdict(list)
    for n, found in edges.items():
        for session in found:
            users[session].append(n)
    seen = set()
    for start in edges:
        if start in seen:
            continue
        seen.add(start)
        records, queue = [], [start]
        while queue:
            n = queue.pop()
            records.append(n)
            for session in edges[n]:
                # Every user joins at the first visit.
                for other in users.pop(session, ()):
                    if other not in seen:
                        seen.add(other)
                        queue.append(other)
        yield sorted(records)


def _moment(found):
    """A row about one moment needs one timed session around it."""
    if len(found) > 1:
        return Result("not_comparable", "several_sessions")
    if not found[0].timed:
        return Result("not_comparable", "local_time_unknown")
    return Result("matched")


def match(sources, rows, point, tolerance=0, elsewhere=lambda: None):
    """Decide every row of `saved_logs.read` once. Returns Results that together hold every index,
    in the order of their first rows.

    `point` is the capture point the records were made at. Without one, sessions at every point are
    offered and nothing is decided. `elsewhere` comes from `outside`.
    """
    point = None if point is None else canonical(point)
    claims = [row["claim"] for row in rows]
    results = []
    edges = {}
    size = 0

    def decide(result, n, found=()):
        result.pairs[n] = list(found)
        results.append(result)

    for n, claim in enumerate(claims):
        if claim is None:
            decide(Result("not_comparable", rows[n]["reason"], column=rows[n]["field"]), n)
            continue
        window = _Window(claim, tolerance)
        points = sources.points(claim)
        near = window.near(sum(points.values(), []) if point is None else points[point])
        found = _on_vlans(claim, near, tolerance)
        size += len(near)
        if size > PAIRS:
            raise Problem("interop_limit", "session_pairs", "reduce_input", limit=PAIRS)
        if point is None:
            decide(Result("not_comparable", "capture_point_not_stated"), n, found)
        elif not found:
            decide(_miss(sources, elsewhere, claim, point, window, near), n)
        elif claim["kind"] == "event":
            decide(_moment(found), n, found)
        else:
            edges[n] = found
    for n, found in _settle(claims, edges, tolerance).items():
        decide(Result("not_comparable", "session_already_matched"), n, found)
        del edges[n]
    for records in _groups(edges):
        pairs = {n: edges[n] for n in records}
        sessions = Result("", pairs=pairs).sessions
        result = _judge([claims[n] for n in records], sessions, sources, tolerance)
        result.pairs = pairs
        results.append(result)
    return sorted(results, key=lambda r: min(r.pairs))
