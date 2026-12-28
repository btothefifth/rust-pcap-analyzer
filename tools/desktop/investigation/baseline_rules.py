"""Compare two windows of one capture point under exact rules.

What was seen counts, however little of its bin was captured. What was not seen
counts only where the bin is covered.
"""

import time
from collections import Counter, defaultdict
from fractions import Fraction
from ipaddress import ip_address
from pathlib import Path

from tools.schemas import Validator

from . import unassigned
from .baseline_inputs import Loss
from .common import MAX_DOC, Problem, canonical, check_cancel, digest, need, read

RULES = "pcap-evidence.baseline-rules.v1"
RUN = "pcap-evidence.anomaly-run.v2"
# Its alerts rest on what one program had read. Nobody had compared that with the packets.
UNCHECKED = "pcap-evidence.anomaly-run.v1"
DEFAULTS = dict(
    feature_keys=1024,
    bins=131072,
    state_bytes=4 << 20,
    alerts=1024,
    evidence_links=16,
    checks=256,
    time_ms=300000,
    output_bytes=MAX_DOC,
)
SCHEMAS = Path(__file__).resolve().parents[3] / "docs/schemas"
NOVELTY = ("new_peer", "new_function_code")
# What each rule compares, beside the capture point, scope, server and unit.
FIELDS = dict(
    new_peer=("client",),
    new_function_code=("function",),
    write_rate=(),
    process_range=("space", "address", "model"),
)
REASONS = dict(
    new_peer="peer_not_in_baseline",
    new_function_code="function_not_in_baseline",
    write_rate="write_rate_above_threshold",
    process_range="outside_baseline_range",
)
WINDOWS = ("baseline", "held_out")
ALERTS = ("alert", "candidate_alert")


class Budget:
    def __init__(self, limits, flag):
        need(isinstance(limits, dict) and limits.keys() <= DEFAULTS.keys(), "limits")
        self.limits = DEFAULTS | limits
        for k, v in self.limits.items():
            need(type(v) is int and (k == "evidence_links") <= v <= DEFAULTS[k], k)
        self.usage = Counter()
        self.flag = flag
        self.start = time.monotonic_ns()

    def bound(self, key, size):
        if size > self.limits[key]:
            raise Problem("baseline_limit", key, "reduce_input", limit=self.limits[key])

    def charge(self, key, n=1):
        self.usage[key] += n
        self.bound(key, self.usage[key])

    def _elapsed_ms(self):
        return (time.monotonic_ns() - self.start + 999999) // 1000000

    def check(self):
        check_cancel(self.flag)
        self.bound("time_ms", self._elapsed_ms())

    def remaining_ms(self):
        return max(0, self.limits["time_ms"] - self._elapsed_ms())

    def leave(self, ms):
        """Let so much of the time be left. What came before was not to take more than the rest."""
        late = self._elapsed_ms() - (self.limits["time_ms"] - ms)
        self.start += max(0, late) * 1000000


def fraction(pair):
    return Fraction(pair["numerator"], pair["denominator"])


def validate(rules):
    need(not Validator(read(SCHEMAS / "baseline-rules.v1.schema.json")).errors(rules), "rules")
    ids = set()
    for rule in rules["rules"]:
        need(rule["id"] not in ids, "rule_id")
        ids.add(rule["id"])
        feature = rule["feature"]
        threshold = rule["threshold"]
        need(
            (
                isinstance(threshold, dict)
                if feature == "write_rate"
                else threshold == ("absent" if feature in NOVELTY else "outside_range")
            ),
            "threshold",
        )
        if "minimum_coverage" in rule:
            need(fraction(rule["minimum_coverage"]) <= 1, "minimum_coverage")
        width = rule["bin_ns"]
        start, end, first, last = (int(n) for n in rule["baseline"] + rule["held_out"])
        need(start < end <= first < last, "windows")
        need(all(n % width == 0 for n in (start, end, first, last)), "bin_alignment")
        for exclusion in rule["exclusions"]:
            if "interval" in exclusion:
                left, right = map(int, exclusion["interval"])
                need(left < right, "interval")
            if "client" in exclusion:
                try:
                    ip_address(exclusion["client"])
                except ValueError:
                    need(False, "client")


def _bins(rule, name):
    start, end = map(int, rule[name])
    return range(start, end, rule["bin_ns"])


def _window(rule, at):
    """The window an exact time lies in."""
    for name in WINDOWS:
        bins = _bins(rule, name)
        if bins.start <= at < bins.stop:
            return name
    return None


def _touched(bins, start, end):
    """Bins that share a moment with the closed interval. None is an unknown bound."""
    lo = bins.start if start is None else max(bins.start, start // bins.step * bins.step)
    hi = bins.stop if end is None else min(bins.stop, end + 1)
    return range(lo, hi, bins.step)


def _concerns(key, scope, ends):
    """Whether a connection between these ends can have a message of a key."""
    if scope != canonical(key["scope"]).decode():
        return False
    server = key["server"]["address"], key["server"]["port"]
    # Each end can be the server, and the other one is its client.
    return any(
        end == server and key.get("client", client) == client
        for end, (client, _) in zip(ends, reversed(ends), strict=True)
    )


def _relevant(loss, key, feature):
    if loss.readings and feature != "process_range":
        return False
    if loss.scope is None or "server" not in key:
        return True
    return _concerns(key, loss.scope, loss.ends)


class Outside:
    """The bins with packets outside of all connections, by the server and the client that these can
    be from. There can be as many of them as keys, so none of these looks at all others."""

    def __init__(self, rule, point, budget):
        # By the server, then by the VLANs, then by the client.
        self.found = defaultdict(lambda: defaultdict(lambda: defaultdict(set)))
        self.of_all = {}
        width = rule["bin_ns"]
        windows = [_bins(rule, name) for name in WINDOWS]
        for (ends, vlans), times in point.lost():
            budget.check()
            starts = {None if time is None else time // width * width for time in times}
            starts = {s for s in starts if s is None or any(s in bins for bins in windows)}
            if not starts:
                continue
            # Each end can be the server, and the other one is its client.
            for end, (client, _) in zip(ends, reversed(ends), strict=True):
                self.found[end][vlans][client] |= starts

    def of(self, key):
        """The bins in which the packets of a key can be. None is one without a time."""
        if "server" not in key:
            rows = [clients for places in self.found.values() for clients in places.values()]
            return set().union(*(bins for clients in rows for bins in clients.values()))
        address, port = key["server"]["address"], key["server"]["port"]
        vlans = tuple(key["scope"]["vlans"])
        places = [
            self.found.get(end, {}) for end in ((address, port), (address, None), (None,) * 2)
        ]
        rows = [place[own] for place in places for own in (vlans, None) if own in place]
        if "client" in key:
            names = key["client"], None
            return set().union(*(row[name] for row in rows for name in names if name in row))
        if (address, port, vlans) not in self.of_all:
            bins = (bins for clients in rows for bins in clients.values())
            self.of_all[address, port, vlans] = set().union(*bins)
        return self.of_all[address, port, vlans]


def overlaps(captures):
    """Times that two files of one point both cover. A packet may be in each."""
    rows = sorted(captures, key=lambda c: (c["first"], c["last"], c["input"]))
    return [
        dict(inputs=[a["input"], b["input"]], first=b["first"], last=min(a["last"], b["last"]))
        for i, a in enumerate(rows)
        for b in rows[i + 1 :]
        if b["first"] < a["last"]
    ]


def coverage(rule, key, point, losses, outside, budget):
    """A bin is covered when captures span it and nothing the key depends on may be missing."""
    width = rule["bin_ns"]
    captures = [
        c
        for c in point.captures
        if "scope" not in key or key["scope"]["interface"] in c["interfaces"]
    ]
    spans = []
    for first, last in sorted((c["first"], c["last"]) for c in captures):
        if spans and first <= spans[-1][1]:
            spans[-1][1] = max(spans[-1][1], last)
        else:
            spans.append([first, last])
    found = {loss for loss in losses if _relevant(loss, key, rule["feature"])}
    lost = outside.of(key)
    doubled = set()
    counts, states = {}, {}
    for name in WINDOWS:
        budget.check()
        bins = _bins(rule, name)
        # Avoid len(range(...)) on untrusted, potentially enormous intervals.
        budget.charge("bins", (bins.stop - bins.start) // width)
        status = dict.fromkeys(bins, "unknown")
        reasons = defaultdict(set)
        for first, last in spans:
            for start in _touched(bins, first, last):
                if first <= start and last >= start + width - 1:
                    status[start] = "covered"
                else:
                    status[start] = "partial"
                    reasons[start].add("partly_captured")
        hidden = [(loss.reason, loss.start, loss.end) for loss in found]
        if name == "baseline" and rule["feature"] in NOVELTY:
            hidden.extend(
                ("excluded_interval", int(e["interval"][0]), int(e["interval"][1]) - 1)
                for e in rule["exclusions"]
                if "interval" in e
            )
        if rule["feature"] == "write_rate":
            for row in overlaps(captures):
                hidden.append(("overlapping_files", row["first"], row["last"]))
                doubled.update(_touched(bins, row["first"], row["last"]))
        hidden.extend(
            (unassigned.REASON, start, start)
            for start in ([None] if None in lost else lost.intersection(bins))
        )
        for reason, first, last in hidden:
            for start in _touched(bins, first, last):
                if status[start] != "unknown":
                    status[start] = "partial"
                    reasons[start].add(reason)
        tally = Counter(status.values())
        uncovered = []
        for start, state in status.items():
            if state == "covered":
                continue
            why = sorted(reasons[start]) or ["not_captured"]
            last = uncovered[-1] if uncovered else None
            if last and (last["end_ns"], last["reasons"]) == (str(start), why):
                last["end_ns"] = str(start + width)
            else:
                uncovered.append(
                    dict(start_ns=str(start), end_ns=str(start + width), status=state, reasons=why)
                )
        counts[name] = dict(
            covered=tally["covered"],
            partial=tally["partial"],
            unknown=tally["unknown"],
            uncovered=uncovered,
        )
        states.update(status)
    return counts, states, doubled


def _register(row):
    return canonical([row[k] for k in ("scope", "server", "unit_id", "space", "address")])


def candidate(rule):
    """Whether a rule also uses what may belong to another request. Its alerts are candidates."""
    return rule.get("certainty") == "candidate"


def doubts(rule, point):
    """Requests of which it is not certain where they begin hide what was there instead."""
    if candidate(rule) or rule["feature"] == "process_range":
        return
    for row in point.requests:
        if not row["verified"]:
            ends = ((row["client"], None), (row["server"]["address"], row["server"]["port"]))
            scope = canonical(row["scope"]).decode()
            yield Loss("framing_not_verified", row["at"], row["at"], scope, ends)


def _group(rule, point, budget):
    """Observations by key, unusable readings by register, and a count for each skip."""
    feature = rule["feature"]
    unsure = "reply_not_verified" if feature == "process_range" else "framing_not_verified"
    groups, unread, skipped = {}, defaultdict(list), Counter()

    def outside(at):
        return at is not None and _window(rule, at) is None

    for row in point.readings if feature == "process_range" else point.requests:
        if outside(row["at"]) or feature == "write_rate" and not row["write"]:
            continue
        reason = row.get("reason")
        if not reason and not row["verified"] and not candidate(rule):
            reason = unsure
        if reason:
            skipped[reason] += 1
            if feature != "process_range":
                continue
            loss = Loss(reason, row["at"], row["at"], readings=True)
            unread[_register(row)].append(loss)
            continue
        key = dict(
            capture_point=rule["scope"]["capture_point"],
            **{k: row[k] for k in ("scope", "server", "unit_id", *FIELDS[feature])},
        )
        token = canonical(key)
        if token not in groups:
            budget.charge("feature_keys")
            groups[token] = (key, [])
        groups[token][1].append(row)
    if feature != "process_range":
        skipped.update(reason for reason, at in point.skipped if not outside(at))
    return [groups[token] for token in sorted(groups)], unread, skipped


def _excluded(item, row):
    if "client" in item:
        return ip_address(row["client"]) == ip_address(item["client"])
    if "function" in item:
        return row["function"] == item["function"]
    start, end = map(int, item["interval"])
    return row["at"] is not None and start <= row["at"] < end


def _statistics(feature, bins):
    """The highest count of a bin, the range of values, or how often the key was seen."""
    if feature == "process_range":
        values = [Fraction(row["value"]) for rows in bins for row in rows]
        if not values:
            return None
        return dict(
            minimum=str(min(values)),
            maximum=str(max(values)),
            readings=len(values),
            candidates=sum(not row["verified"] for rows in bins for row in rows),
        )
    sizes = [len(rows) for rows in bins]
    return max(sizes, default=0) if feature == "write_rate" else sum(sizes)


def _beyond(value, baseline):
    return not Fraction(baseline["minimum"]) <= Fraction(value) <= Fraction(baseline["maximum"])


def _differs(rule, baseline, observed):
    if rule["feature"] == "process_range":
        return any(_beyond(observed[k], baseline) for k in ("minimum", "maximum"))
    if rule["feature"] == "write_rate":
        return (observed or 0) > fraction(rule["threshold"]) * baseline
    return bool(observed) and not baseline


def _decide(rule, basis, status, observed, *, doubled, unread, hidden):
    feature, baseline = rule["feature"], basis["baseline"]
    covered = status == "covered"
    incomparable = feature == "process_range" and None in (baseline, observed)
    if incomparable and unread:
        return "uninterpreted", "no_usable_value"
    if not basis["denominator"]:
        return "insufficient_data", "no_covered_baseline"
    if doubled:
        return "insufficient_data", "overlapping_files"
    if incomparable:
        return "insufficient_data", "no_comparable_value" if covered else "held_out_gap"
    differs = _differs(rule, baseline, observed)
    if not differs and not covered:
        return "insufficient_data", "held_out_gap"
    minimum = fraction(rule["minimum_coverage"]) if "minimum_coverage" in rule else 1
    if differs and (hidden or Fraction(basis["denominator"], basis["baseline_bins"]) < minimum):
        return "partial_scope", "baseline_coverage"
    # An observation without a time cannot make a known peer or function new.
    if basis["unknown_time"] and not (feature in NOVELTY and baseline):
        return "partial_scope", "unknown_time"
    if not differs:
        return "no_alert", "condition_not_met"
    return "candidate_alert" if candidate(rule) else "alert", REASONS[feature]


def _proof(rule, rows, baseline, limit):
    """The observations that show the alert come first, then the others by time."""

    def rank(row):
        inside = rule["feature"] == "process_range" and not _beyond(row["value"], baseline)
        return inside, row["at"], row["evidence"]["id"]

    rows = sorted(rows, key=rank)
    clients = Counter(row["client"] for row in rows).most_common(limit)
    return dict(
        evidence=[row["evidence"] for row in rows[:limit]],
        evidence_count=len(rows),
        clients=[dict(address=address, count=n) for address, n in clients],
    )


def _result(rule, key, rows, point, losses, outside, unread, budget):
    feature, width = rule["feature"], rule["bin_ns"]
    counts, states, doubled = coverage(rule, key, point, [*losses, *unread], outside, budget)
    excluded = [
        dict(exclusion=e, baseline=0, held_out=0, unknown_time=0) for e in rule["exclusions"]
    ]
    by_bin, unknown = defaultdict(list), 0
    for row in rows:
        at = row["at"]
        for item in excluded:
            if _excluded(item["exclusion"], row):
                item["unknown_time" if at is None else _window(rule, at)] += 1
                break
        else:
            if at is None:
                unknown += 1
            else:
                by_bin[at // width * width].append(row)
    denominator = counts["baseline"]["covered"]
    seen = [by_bin[b] for b in _bins(rule, "baseline") if b in by_bin and b not in doubled]
    basis = dict(
        rule=rule,
        feature_key=key,
        coverage=counts,
        denominator=denominator,
        baseline_bins=sum(counts["baseline"][k] for k in ("covered", "partial", "unknown")),
        baseline=_statistics(feature, seen) if denominator else None,
        unknown_time=unknown,
        excluded=excluded,
    )
    budget.charge("state_bytes", len(canonical(basis)))
    # Absence from the baseline means nothing if the rule itself removed the key there.
    hidden = feature in NOVELTY and any(
        item["baseline"] for item in excluded if "interval" in item["exclusion"]
    )
    held = _bins(rule, "held_out")
    blind = {start for loss in unread for start in _touched(held, loss.start, loss.end)}
    bins = []
    for start in held:
        found = by_bin.get(start, [])
        observed = None
        if start not in doubled and (found or states[start] == "covered"):
            observed = _statistics(feature, [found])
        outcome, reason = _decide(
            rule,
            basis,
            states[start],
            observed,
            doubled=start in doubled,
            unread=start in blind,
            hidden=hidden,
        )
        item = dict(start_ns=str(start), observed=observed, outcome=outcome, reason=reason)
        if outcome in ALERTS:
            budget.charge("alerts")
            item.update(_proof(rule, found, basis["baseline"], budget.limits["evidence_links"]))
        bins.append(item)
    return dict(basis, bins=bins)


def evaluate(rules, points, budget):
    """One result per rule and key, and the observations each rule could not use."""
    results, omitted = [], []
    for rule in rules["rules"]:
        point = points[rule["scope"]["capture_point"]]
        width = rule["bin_ns"]
        # Times within one bin act alike. A capture of cut frames would list each of them.
        losses = {
            loss._replace(
                start=None if loss.start is None else loss.start // width * width,
                end=None if loss.end is None else loss.end // width * width,
            )
            for loss in (*point.losses, *doubts(rule, point))
        }
        outside = Outside(rule, point, budget)
        groups, unread, skipped = _group(rule, point, budget)
        omitted.extend(dict(rule=rule["id"], reason=k, count=n) for k, n in sorted(skipped.items()))
        everything = [loss for rows in unread.values() for loss in rows]
        for key, rows in groups or [(dict(capture_point=rule["scope"]["capture_point"]), [])]:
            blind = unread.get(_register(key), []) if "address" in key else everything
            result = _result(rule, key, rows, point, losses, outside, blind, budget)
            budget.charge("output_bytes", len(canonical(result)))
            results.append(result)
    return results, omitted


class _Needed:
    """The connections of one capture point that can have a message of a key, in the baseline and in
    a bin after it. Many bins and keys need the same ones, so none of them has a list of its own."""

    def __init__(self, reads, budget):
        # By the scope, the server and the client, or None for each client.
        self.reads = defaultdict(dict)
        self.parts = {}
        for one in reads:
            budget.check()
            # Each end can be the server, and the other one is its client.
            for end, (client, _) in zip(one.ends, reversed(one.ends), strict=True):
                for name in (client, None):
                    self.reads[one.scope, end, name][one.key] = one

    def of(self, rule, key, start):
        """Names what :meth:`find` finds."""
        server = key["server"]["address"], key["server"]["port"]
        place = canonical(key["scope"]).decode(), server, key.get("client")
        baseline = _bins(rule, "baseline")
        return place, (baseline.start, baseline.stop), (start, start + rule["bin_ns"])

    def find(self, name):
        """Those of the baseline by their names, and a list of the others."""
        place, baseline, held = name
        if (place, baseline) not in self.parts:
            reads = self.reads.get(place, {})
            old = {read.key: read for read in _during(reads.values(), *baseline)}
            others = [read for read in reads.values() if read.key not in old]
            self.parts[place, baseline] = old, others
        old, others = self.parts[place, baseline]
        return old, _during(others, *held)


def _during(reads, start, stop):
    """The reads that share a moment with this time. None is an unknown bound."""
    return [
        read
        for read in reads
        if (read.start is None or read.start < stop) and (read.end is None or read.end >= start)
    ]


def check(results, points, again, budget):
    """An alert is one if what was read from the packets a second time says the same. That takes
    all connections that can have a message of its key, in the baseline and in its bin: what the
    baseline did not have, no single message shows. `again` reads one of them. The other alerts
    are candidates, and each one says how many of its connections were read. So does the result,
    for all of them."""
    until = budget.remaining_ms() // 2
    needed, alerts, first, every = {}, defaultdict(list), {}, set()
    for result in results:
        rule, key = result["rule"], result["feature_key"]
        found = [item for item in result["bins"] if item["outcome"] in ALERTS]
        if not found:
            continue
        point = rule["scope"]["capture_point"]
        if point not in needed:
            needed[point] = _Needed(points[point].read, budget)
        for item in found:
            name = point, needed[point].of(rule, key, int(item["start_ns"]))
            alerts[name].append(item)
            # A rule that uses what is not certain has only candidates.
            first[name] = first.get(name, False) or not candidate(rule)
    for point, name in alerts:
        budget.check()
        old, new = needed[point].find(name)
        # Neither can one be more that needs a connection which nobody could read once.
        unread = any(read.job is None for reads in (old.values(), new) for read in reads)
        first[point, name] &= not unread
        every.update(old, (read.key for read in new))
    done = set()
    for point, name in sorted(alerts, key=lambda name: not first[name]):
        old, new = needed[point].find(name)
        jobs = {read.key: read.job for read in (*old.values(), *new)}
        missing = sorted(key for key, job in jobs.items() if job and key not in done)
        if len(done) + len(missing) > budget.limits["checks"]:
            continue
        for key in missing:
            check_cancel(budget.flag)
            if budget.remaining_ms() < until:
                break
            again(jobs[key])
            done.add(key)
    for (point, name), items in alerts.items():
        check_cancel(budget.flag)
        old, new = needed[point].find(name)
        count = len(done & old.keys()) + sum(read.key in done for read in new)
        for item in items:
            item["checked"] = dict(connections=count, of=len(old) + len(new))
            if count < len(old) + len(new):
                item["outcome"] = "candidate_alert"
    # One of them can take longer than all of them may. That is no reason to have no result.
    budget.leave(until)
    return dict(connections=len(done), of=len(every))


def alert(run_key, rule, key, start_ns):
    return digest([run_key, rule["id"], rule["version"], key, start_ns])


def comparisons(run):
    """Each compared bin together with the basis its result states."""
    for result in run["results"]:
        for item in result["bins"]:
            yield {**{k: v for k, v in result.items() if k != "bins"}, **item}
