"""Exact comparisons over projected Modbus register items and scoped quality evidence."""

import time
from collections import Counter, defaultdict
from fractions import Fraction
from pathlib import Path

from tools.schemas import Validator

from .common import MAX_DOC, Problem, canonical, check_cancel, digest, read

RULES = "pcap-evidence.baseline-rules.v1"
RUN = "pcap-evidence.anomaly-run.v1"
DEFAULTS = dict(
    feature_keys=256,
    bins=4096,
    state_bytes=4 << 20,
    alerts=256,
    evidence_links=128,
    time_ms=60000,
    output_bytes=MAX_DOC,
)
SCHEMAS = Path(__file__).resolve().parents[3] / "docs/schemas"
NOVELTY = ("new_peer", "new_function_code")
REASONS = dict(
    new_peer="peer_not_in_baseline",
    new_function_code="function_not_in_baseline",
    write_rate="write_rate_above_threshold",
    process_range="outside_baseline_range",
)


def need(ok, field):
    if not ok:
        raise Problem("invalid_request", field, "check_request")


class Budget:
    def __init__(self, limits, flag):
        need(isinstance(limits, dict) and limits.keys() <= DEFAULTS.keys(), "limits")
        self.limits = DEFAULTS | limits
        for k, v in self.limits.items():
            need(type(v) is int and 0 <= v <= DEFAULTS[k], k)
        self.usage = Counter()
        self.flag = flag
        self.start = time.monotonic_ns()

    def bound(self, key, size):
        if size > self.limits[key]:
            raise Problem("baseline_limit", key, "reduce_input", limit=self.limits[key])

    def charge(self, key, n=1):
        self.usage[key] += n
        self.bound(key, self.usage[key])

    def check(self):
        check_cancel(self.flag)
        elapsed = time.monotonic_ns() - self.start
        self.bound("time_ms", (elapsed + 999999) // 1000000)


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
            need(
                feature not in NOVELTY and fraction(rule["minimum_coverage"]) <= 1,
                "minimum_coverage",
            )
        width = rule["bin_ns"]
        start, end, first, last = (int(n) for n in rule["baseline"] + rule["held_out"])
        need(
            start < end <= first < last and all(n % width == 0 for n in (start, end, first, last)),
            "windows",
        )
        for exclusion in rule["exclusions"]:
            if "interval" in exclusion:
                left, right = map(int, exclusion["interval"])
                need(left < right, "interval")


def _bins(rule, name):
    start, end = map(int, rule[name])
    return range(start, end, rule["bin_ns"])


def coverage(rule, times, bands, budget):
    """Only a timed packet in this scope can give a bin positive coverage."""
    width = rule["bin_ns"]
    states = {}
    counts = {}
    for name in ("baseline", "held_out"):
        bins = _bins(rule, name)
        # Avoid len(range(...)) on untrusted, potentially enormous intervals.
        budget.charge("bins", (bins.stop - bins.start) // width)
        status = {start: ("covered" if start in times else "unknown") for start in bins}
        for band in bands:
            budget.check()
            kind = band["kind"]
            reason = band["reason"]
            if kind == "informational":
                continue
            if kind == "pairing-limiting" or reason == "midstream_start":
                if rule["feature"] != "process_range":
                    continue
            left, right = band["from_ns"], band["to_ns"]
            lo = bins.start if left is None else int(left)
            hi = bins.stop if right is None else int(right)
            if left is not None and right is not None and hi < lo:
                lo, hi = hi, lo
            severity = (
                "unknown" if reason in ("chain_gap", "unclosed_end", "not_replayed") else "partial"
            )
            for start in range(max(bins.start, lo // width * width), min(bins.stop, hi + 1), width):
                if status[start] != "unknown":
                    status[start] = severity
        tally = Counter(status.values())
        counts[name] = dict(
            covered=tally["covered"],
            partial=tally["partial"],
            unknown=tally["unknown"],
            uncovered=[
                dict(start_ns=str(s), end_ns=str(s + width), status=v)
                for s, v in status.items()
                if v != "covered"
            ],
        )
        states.update(status)
    return counts, states


def _feature(feature, row):
    if feature == "write_rate" and row["operation"] != "write":
        return None
    if feature == "process_range" and (row["operation"] != "read" or row.get("continuation")):
        return None
    if feature in NOVELTY and not row["request"]:
        return None
    key = dict(
        input=row["input"],
        capture_point=row["capture_point"],
        scope=row["scope"],
        service=row["service"],
        unit_id=row["unit_id"],
    )
    if feature == "new_peer":
        key.update(peer=row["peer"])
    if feature == "new_function_code":
        key.update(function=row["function"], role="request")
    if feature == "process_range":
        key.update(address=row["address"], space=row["space"], model=row["model"])
    return key


def _excluded(item, row, at):
    if "peer" in item:
        return row["peer"] == item["peer"]
    if "function" in item:
        return row["function"] == item["function"]
    start, end = map(int, item["interval"])
    return at is not None and start <= at < end


def _group(rule, rows, budget):
    groups = {}
    seen = set()
    feature = rule["feature"]
    base, test = _bins(rule, "baseline"), _bins(rule, "held_out")
    for row in rows:
        if row["capture_point"] != rule["scope"]["capture_point"]:
            continue
        key = _feature(feature, row)
        if key is None:
            continue
        stamp = row["response_ns" if feature == "process_range" else "request_ns"]
        at = None if stamp is None else int(stamp)
        if at is not None and not (base.start <= at < base.stop or test.start <= at < test.stop):
            continue
        if feature in NOVELTY:
            # An FC23 request may also contribute multiple response words.
            if (row["input"], row["request"]) in seen:
                continue
            seen.add((row["input"], row["request"]))
        token = digest(key)
        if token not in groups:
            budget.charge("feature_keys")
            groups[token] = (key, [])
        groups[token][1].append((at, row))
    return [groups[k] for k in sorted(groups)]


def _statistics(feature, values, covered):
    if not covered:
        return None
    if feature == "process_range":
        numbers = [Fraction(r["value"]) for rows in values for r in rows if r["value"] is not None]
        if not numbers:
            return None
        return dict(minimum=str(min(numbers)), maximum=str(max(numbers)))
    sizes = [len(rows) for rows in values]
    return max(sizes) if feature == "write_rate" else sum(sizes)


def _decide(rule, denominator, status, unknown, baseline, observed, rows):
    feature = rule["feature"]
    if not denominator or status != "covered":
        return "insufficient_data", "no_covered_baseline" if not denominator else "held_out_gap"
    covered = Fraction(denominator, len(_bins(rule, "baseline")))
    minimum = fraction(rule["minimum_coverage"]) if "minimum_coverage" in rule else 1
    if covered < minimum:
        return "partial_scope", "baseline_coverage"
    if feature == "process_range" and any(r["value"] is None for r in rows):
        return "uninterpreted", "map_unavailable"
    if unknown:
        return "partial_scope", "unknown_time"
    if feature == "process_range":
        if baseline is None or observed is None:
            return "insufficient_data", "no_comparable_value"
        differs = Fraction(observed["minimum"]) < Fraction(baseline["minimum"]) or Fraction(
            observed["maximum"]
        ) > Fraction(baseline["maximum"])
    elif feature == "write_rate":
        differs = observed > fraction(rule["threshold"]) * baseline
    else:
        differs = observed > 0 and not baseline
    return ("alert", REASONS[feature]) if differs else ("no_alert", "condition_not_met")


def evaluate(rules, rows, views, run_key, budget):
    """views is keyed by (input, width, packet scope digest). No user-supplied observations."""
    results = []
    for rule in rules["rules"]:
        feature = rule["feature"]
        width = rule["bin_ns"]
        groups = _group(rule, rows, budget)
        if not groups:
            groups = [(dict(capture_point=rule["scope"]["capture_point"]), [])]
        for key, items in groups:
            budget.check()
            times, bands = views.get(
                (key.get("input"), width, digest(key.get("scope"))), (set(), [])
            )
            counts, states = coverage(rule, times, bands, budget)
            by_bin = defaultdict(list)
            excluded = [dict(exclusion=e, removed=0) for e in rule["exclusions"]]
            unknown = 0
            for at, row in items:
                for ex in excluded:
                    if _excluded(ex["exclusion"], row, at):
                        ex["removed"] += 1
                        break
                else:
                    if at is None:
                        unknown += 1
                    else:
                        start = at // width * width
                        if states[start] == "covered":
                            by_bin[start].append(row)
            denominator = counts["baseline"]["covered"]
            values = [by_bin[b] for b in _bins(rule, "baseline") if states[b] == "covered"]
            baseline = _statistics(feature, values, denominator)
            basis = dict(
                rule=rule,
                feature_key=key,
                coverage=counts,
                denominator=denominator,
                baseline_bins=len(_bins(rule, "baseline")),
                baseline=baseline,
                unknown_time=unknown,
                excluded=excluded,
            )
            budget.charge("state_bytes", len(canonical(basis)))
            for start in _bins(rule, "held_out"):
                selected = by_bin[start]
                observed = _statistics(
                    feature, [selected], denominator and states[start] == "covered"
                )
                outcome, reason = _decide(
                    rule, denominator, states[start], unknown, baseline, observed, selected
                )
                alert = None
                links = []
                if outcome == "alert":
                    budget.charge("alerts")
                    budget.bound("evidence_links", len(selected))
                    links = sorted((r["evidence"] for r in selected), key=canonical)
                    alert = digest([run_key, rule["id"], rule["version"], key, str(start)])
                result = dict(
                    **basis,
                    start_ns=str(start),
                    observed=observed,
                    outcome=outcome,
                    reason=reason,
                    alert=alert,
                    evidence=links,
                    evidence_count=len(links),
                )
                budget.charge("output_bytes", len(canonical(result)))
                results.append(result)
    return results
