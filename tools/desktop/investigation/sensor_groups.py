"""Exact clock intervals and deterministic, pairwise many-to-many comparisons."""

import re
import time
from collections import defaultdict
from itertools import combinations

from .common import MAX_DOC, Problem, canonical, check_cancel, checked, digest

CLOCK = "pcap-evidence.clock-model.v1"
PROFILE = "pcap-evidence.correlation-profile.v1"
RESULT = "pcap-evidence.sensor-correlation.v1"
BASES = ("session", "ip_packet_exact", "transport_segment", "transaction")
MAXIMUM = dict(
    window_ns=86_400_000_000_000,
    groups=16384,
    state_bytes=128 << 20,
    output_bytes=MAX_DOC,
    time_ms=120000,
    comparisons=2_000_000,
)
DEFAULTS = dict(MAXIMUM, groups=4096, state_bytes=64 << 20, time_ms=60000)


def need(ok, field):
    if not ok:
        raise Problem("invalid_request", field, "check_request")


class Budget:
    """Charge canonical state and output separately. Never return a prefix on exhaustion."""

    def __init__(self, limits, flag):
        need(isinstance(limits, dict) and limits.keys() <= MAXIMUM.keys(), "limits")
        self.limits = DEFAULTS | limits
        for key, n in self.limits.items():
            need(type(n) is int and 0 <= n <= MAXIMUM[key], key)
        self.flag = flag
        self.start = time.monotonic_ns()
        self.state = self.comparisons = self.output = 0

    def bound(self, field, actual):
        limit = self.limits[field]
        if actual > limit:
            raise Problem("correlation_limit", field, "reduce_input", limit=limit)

    def check(self):
        check_cancel(self.flag)
        self.bound("time_ms", (time.monotonic_ns() - self.start + 999999) // 1000000)

    def retain(self, item):
        self.state += len(canonical(item))
        self.bound("state_bytes", self.state)

    def compare(self):
        self.comparisons += 1
        self.bound("comparisons", self.comparisons)
        if self.comparisons % 256 == 0:
            self.check()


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


def validate(profile, clocks, entries):
    need(
        isinstance(profile, dict)
        and profile.keys()
        == {
            "schema",
            "inputs",
            "basis",
            "reference",
            "window_ns",
            "candidates",
            "scope_equivalences",
        }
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
    reference = _name(profile["reference"])
    need(len(points) == len(ids) and reference in points, "capture_point")
    need(0 <= number(profile["window_ns"]) <= MAXIMUM["window_ns"], "window_ns")
    need(type(profile["candidates"]) is int and 1 <= profile["candidates"] <= 256, "candidates")
    aliases = profile["scope_equivalences"]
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
    need(isinstance(clocks, list) and len(clocks) <= len(ids), "clocks")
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
    return scopes, models


def normalize(model, stamps):
    """Require a valid model throughout a session. Never interpolate across a clock gap."""
    if not model:
        return None, "clock_unknown"
    if not stamps or any(s["timestamp_ns"] is None for s in stamps):
        return None, "time_unresolved"
    times = [int(s["timestamp_ns"]) for s in stamps]
    start, end = min(times), max(times)
    lows, highs, used = [], [], []
    for i, row in enumerate(model["intervals"]):
        a, b = int(row["start_ns"]), int(row["end_ns"])
        if b <= start:
            continue
        if a > start:
            break
        delta, error = int(row["offset_ns"]), int(row["uncertainty_ns"])
        lows.append(start + delta - error)
        highs.append(min(end, b - 1) + delta + error)
        used.append(i)
        if end < b:
            return dict(start_ns=str(min(lows)), end_ns=str(max(highs)), intervals=used), None
        start = b
    return None, "clock_unknown"


def _limits(row, basis):
    if row["reason"] == "not_replayed":
        return False
    return (
        row["kind"] == "reconstruction-limiting"
        or (row["kind"] == "pairing-limiting" and basis == "transaction")
        or row["metric"] in ("stream.gap", "inferred_loss", "frame")
        or row["reason"] in ("unknown_time", "chain_gap")
    )


def visibility(view, basis, scope, sessions, interval, clock, window):
    """Only claim coverage within witnessed bounds, excluding limiting quality rows."""
    unknown = "interval_not_covered"
    if not clock or not interval or not view["extent"]:
        return unknown
    lo, hi = int(interval["start_ns"]) - window, int(interval["end_ns"]) + window
    start, end = view["extent"]
    if start > lo or end < hi:
        return unknown
    for row in view["rows"]:
        if not _limits(row, basis):
            continue
        if row["scope"] == "session":
            if row["session"] not in sessions:
                continue
        elif row["scope"] == "packet_scope":
            if row["packet_scope"] != scope:
                continue
        elif row["reason"] != "chain_gap" and row["metric"] != "time":
            # The receipt repeats scoped diagnostics at member and capture-point levels.
            if all("session" in link for link in row["links"]):
                continue
        at = row["bin_start_ns"]
        if at not in (None, "unknown_time"):
            span, _ = normalize(
                clock, [dict(timestamp_ns=str(x)) for x in (int(at), int(at) + view["bin_ns"] - 1)]
            )
            if span and (int(span["start_ns"]) > hi or int(span["end_ns"]) < lo):
                continue
        return unknown
    return "not_observed_in_covered_interval"


def _within(a, b, window, field="normalized"):
    x, y = a[field], b[field]
    return (
        not x
        or not y
        or (
            int(x["start_ns"]) <= int(y["end_ns"]) + window
            and int(y["start_ns"]) <= int(x["end_ns"]) + window
        )
    )


def _status(a, b):
    if a["time_status"] or b["time_status"]:
        return (
            "clock_unknown"
            if "clock_unknown" in (a["time_status"], b["time_status"])
            else "time_unresolved"
        )
    if a["content_sha256"] == b["content_sha256"]:
        return "candidate"
    left, right = a.get("roles", {}), b.get("roles", {})
    common = left.keys() & right.keys()
    if common and left.keys() != right.keys() and all(left[k] == right[k] for k in common):
        return "partial_visibility"
    return "contradictory"


def _order(members):
    if len(members) == 2 and all(m["normalized"] for m in members):
        for a, b in (members, members[::-1]):
            if int(a["normalized"]["end_ns"]) < int(b["normalized"]["start_ns"]):
                return dict(before=a["id"], after=b["id"])
    return "order_unknown"


def _pair(left, right, window, cap, budget):
    """Equal neighborhoods form complete bipartite groups. Never infer transitive matches."""
    buckets = defaultdict(list)
    for b in right:
        buckets[b["key_sha256"]].append(b)
    matches = defaultdict(list)
    seen = set()
    degrees = defaultdict(int)
    for a in left:
        partners = []
        for b in buckets[a["key_sha256"]]:
            budget.compare()
            if _within(a, b, window):
                seen.add(b["id"])
                degrees[b["id"]] += 1
                if len(partners) <= cap:
                    budget.retain([a["id"], b["id"]])
                    partners.append(b["id"])
        if partners:
            matches[tuple(partners)].append(a)
        else:
            yield [a], [], False, False
    by_id = {b["id"]: b for b in right}
    for ids, anchors in matches.items():
        # Cap the neighborhood on either side. Never combine two different
        # truncated neighborhoods into a definitive candidate claim.
        overflow = len(ids) > cap or any(degrees[k] > cap for k in ids)
        ambiguous = len(ids) > 1 or any(degrees[k] > 1 for k in ids)
        yield anchors[:cap], [by_id[k] for k in ids[:cap]], overflow, ambiguous
    for b in right:
        if b["id"] not in seen:
            yield [], [b], False, False


def build(profile, observations, views, models, budget):
    basis = profile["basis"]
    window = int(profile["window_ns"])
    groups = []
    profile_id = digest(profile)
    for one, two in combinations(sorted(observations), 2):
        left, right = observations[one], observations[two]
        local = {one: defaultdict(list), two: defaultdict(list)}
        keys = {one: set(), two: set()}
        for point in (one, two):
            for row in observations[point]:
                local[point][row["conversation"]].append(row)
                keys[point].add(row["key_sha256"])
        for aa, bb, overflow, ambiguous in _pair(
            left, right, window, profile["candidates"], budget
        ):
            budget.check()
            budget.bound("groups", len(groups) + 1)
            members = aa + bb
            visibility_reason = None
            missing = None
            outcomes = []
            if not aa or not bb:
                present = members[0]
                other = two if aa else one
                status = present["time_status"] or "no_candidate"
                if other not in models:
                    status = "clock_unknown"
                elif (
                    status == "no_candidate"
                    and basis != "session"
                    and present["key_sha256"] not in keys[other]
                ):
                    # A counterpart conversation without this packet is evidence
                    # of partial visibility. Tuple reuse alone is insufficient.
                    for candidate in local[other][present["conversation"]]:
                        budget.compare()
                        if (
                            candidate["session_interval"]
                            and present["session_interval"]
                            and _within(present, candidate, window, "session_interval")
                        ):
                            status, missing = "partial_visibility", other
                            break
            elif overflow:
                status = "candidates_exceed_budget"
            elif ambiguous:
                status = "ambiguous"
                for a in aa:
                    for b in bb:
                        budget.compare()
                        item = dict(a=a["id"], b=b["id"], status=_status(a, b))
                        budget.retain(item)
                        outcomes.append(item)
                if all(row["status"] == outcomes[0]["status"] for row in outcomes) and outcomes[0][
                    "status"
                ] in ("time_unresolved", "clock_unknown"):
                    status = outcomes[0]["status"]
            else:
                a, b = members
                status = _status(a, b)
                if status == "partial_visibility":
                    present, absent = (a, b) if len(a["roles"]) > len(b["roles"]) else (b, a)
                    missing = absent["capture_point"]
            if missing:
                other = views[missing]
                scope = other["conversations"].get(present["conversation"])
                interval = present.get("response_interval", present["normalized"])
                visibility_reason = visibility(
                    other,
                    basis,
                    scope,
                    other["sessions"].get(present["conversation"], ()),
                    interval,
                    models.get(missing),
                    window,
                )
            if status == "clock_unknown":
                members = [
                    dict(m, normalized=None, session_interval=None, response_interval=None)
                    for m in members
                ]
            points = [one, two]
            group = dict(
                id=digest([profile_id, basis, points, [m["id"] for m in members]]),
                basis=basis,
                status=status,
                counts={one: len(aa), two: len(bb)},
                members=members,
                order=_order(members),
                more=overflow,
                comparisons=outcomes,
                missing_at=missing,
                visibility=visibility_reason,
            )
            budget.output += len(canonical(group))
            budget.bound("output_bytes", budget.output)
            groups.append(group)
    return groups
