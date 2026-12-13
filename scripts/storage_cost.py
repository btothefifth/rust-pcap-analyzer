"""Price a ledger and compare layouts. Example rates are synthetic, never live prices."""

import argparse
import json
import sys
from collections import defaultdict
from datetime import date
from decimal import Decimal
from fractions import Fraction
from math import ceil
from pathlib import Path

from tools.desktop.investigation.common import digest, read

GIB = 1 << 30
UNITS = {
    "GB-month": 10**9,
    "GiB-month": GIB,
    "GB": 10**9,
    "GiB": GIB,
    "request": 1,
    "cpu-second": 1,
    "hour": 1,
    "operation": 1,
}
CARD = "pcap-evidence.rate-card.v1"
LEDGER = "pcap-evidence.usage.v1"


def crossover(extra_fixed, saving):
    """Whole accesses to recover the extra fixed expense in the same period."""
    if extra_fixed <= 0:
        return 0
    return ceil(Fraction(extra_fixed) / Fraction(saving)) if saving > 0 else None


def number(value):
    if isinstance(value, bool) or not isinstance(value, (str, int, float, Decimal)):
        raise ValueError("a nonnegative finite quantity is required")
    amount = Decimal(str(value))
    if not amount.is_finite() or amount < 0 or amount.adjusted() > 40 or amount.adjusted() < -40:
        raise ValueError("quantity outside the supported range")
    return amount


def ratio(top, bottom):
    return None if not bottom else top / bottom


def require(ok, field):
    if not ok:
        raise ValueError(f"invalid {field}")


def validate(card, as_of):
    require(card["schema"] == CARD, "rate card")
    for name in ("currency", "region"):
        require(isinstance(card[name], str) and card[name].strip(), name)
    require(isinstance(card["rates"], dict) and number(card["month_days"]) > 0, "billing period")
    for key, rate in card["rates"].items():
        require(rate["unit"] in UNITS and rate["provenance"], key)
        require(date.fromisoformat(rate["from"]) <= as_of < date.fromisoformat(rate["until"]), key)
        for field in ("included", "minimum_days", "round_up", "price"):
            number(rate[field])
        if not rate["unit"].endswith("-month"):
            require(number(rate["minimum_days"]) == 0, key)


def price(card, ledger):
    """Apply per-item rounding then one shared included allowance per rate."""
    require(ledger["schema"] == LEDGER, "ledger")
    validate(card, date.fromisoformat(ledger["as_of"]))
    rates = card["rates"]
    remaining = {k: number(r["included"]) for k, r in rates.items()}
    totals = dict(fixed=Decimal(0), marginal=Decimal(0))
    observed = defaultdict(int)
    missing, estimated, charges = [], [], []
    seen = set()
    for row in ledger["items"]:
        key, name, kind = row["id"], row["rate"], row["kind"]
        require(key and key not in seen and kind in totals, "duplicate item or cost type")
        seen.add(key)
        require(row["basis"] in ("measured", "estimate", "unknown"), key)
        if row["basis"] == "estimate":
            estimated.append(key)
        if row["basis"] == "unknown" or row.get("quantity") is None:
            missing.append(key)
            continue
        amount = number(row["quantity"])
        count = row.get("count", 1)
        require(type(count) is int and count > 0, key)
        unit = row["unit"]
        require(unit in UNITS, key)
        storage = unit.endswith("-month")
        if storage:
            require(row["class"] in ("source", "derived") and row["generation"], key)
            require(type(row["retained"]) is bool and type(row["quantity"]) is int, key)
            days = number(row["days"])
            if row["retained"]:
                observed[row["class"]] += row["quantity"] * count
        if name not in rates:
            missing.append(key)
            continue
        rate = rates[name]
        require(unit == rate["unit"], key)
        exact = Fraction(amount) / UNITS[unit]
        if storage:
            exact *= Fraction(max(days, number(rate["minimum_days"]))) / Fraction(
                number(card["month_days"])
            )
        increment = number(rate["round_up"])
        if increment:
            units = ceil(exact / Fraction(increment)) * increment
        else:
            units = Decimal(exact.numerator) / exact.denominator
        units *= count
        included = min(units, remaining[name])
        remaining[name] -= included
        amortize = number(row.get("amortize_months", 1))
        require(amortize >= 1, key)
        cost = (units - included) * number(rate["price"]) / amortize
        totals[kind] += cost
        charges.append(
            dict(
                id=key,
                rate=name,
                observed=amount * count,
                billed_units=units - included,
                included_units=included,
                unit=unit,
                cost=cost,
                kind=kind,
            )
        )
    captured = number(ledger["capture_bytes"])
    retained = observed["source"] + observed["derived"]
    if "retained_bytes" in ledger:
        require(number(ledger["retained_bytes"]) == retained, "retained inventory")
    total = None if missing else sum(totals.values())
    denominators = dict(
        input_gib_month=number(ledger["input_byte_days"]) / GIB / number(card["month_days"]),
        million_observations=number(ledger["observations"]) / 10**6,
        thousand_successful_queries=number(ledger["successful_queries"]) / 1000,
    )
    return dict(
        schema="pcap-evidence.storage-cost.v1",
        currency=card["currency"],
        region=card["region"],
        as_of=ledger["as_of"],
        card_sha256=digest(card),
        ledger_sha256=digest(ledger),
        charges=charges,
        known_subtotals=totals,
        missing=missing,
        estimates=estimated,
        total=total,
        normalized={
            k: ratio(total, v) if total is not None else None for k, v in denominators.items()
        },
        bytes=dict(
            source=observed["source"],
            derived=observed["derived"],
            retained=retained,
            captured=captured,
            fetched=number(ledger["fetched_bytes"]),
            useful=number(ledger["useful_bytes"]),
        ),
        amplification=dict(
            retained=ratio(retained, captured),
            derived=ratio(observed["derived"], captured),
            read=ratio(number(ledger["fetched_bytes"]), number(ledger["useful_bytes"])),
        ),
    )


# Targets are supplied before running a comparison. Unknown targets leave the
# operator's control in place and only allow relative comparisons.
MINIMUM = {"ingest_mib_s", "retention_days", "readers"}
MAXIMUM = {"lag_ms", "peak_bytes", "recovery_ms", "regression_fraction"}
CHECKS = ("correct", "evidence_verified", "recovered", "within_limits", "same_engine_tested")


def select(manifest, candidates):
    """Select only eligible layouts. All costs must use the same currency and period."""
    targets = manifest["targets"]
    require(targets.keys() == MINIMUM | MAXIMUM | {"latency_ms"}, "targets")
    queries = targets["latency_ms"]
    require(queries, "critical queries")
    frozen = all(t is not None for t in [*targets.values(), *queries.values()])
    by_name = {c["name"]: c for c in candidates}
    control = manifest["control"]
    require(len(by_name) == len(candidates) and control in by_name, "candidates")
    valid, rejected, relative = {}, {}, {}
    for name, row in by_name.items():
        reasons = [k for k in CHECKS if row.get(k) is not True]
        if row.get("cost") is None:
            reasons.append("unknown_cost")
        else:
            number(row["cost"])
        for k in sorted((MINIMUM | MAXIMUM) - {"regression_fraction"}):
            if targets[k] is None:
                continue
            if row.get(k) is None or (
                number(row[k]) < number(targets[k])
                if k in MINIMUM
                else number(row[k]) > number(targets[k])
            ):
                reasons.append(k)
        relative[name] = {}
        for query, target in queries.items():
            value = row.get("latency_ms", {}).get(query)
            base = by_name[control].get("latency_ms", {}).get(query)
            if value is None or (target is not None and number(value) > number(target)):
                reasons.append(query)
            if value is not None and base is not None and number(base):
                relative[name][query] = number(value) / number(base) - 1
                if targets["regression_fraction"] is not None and (
                    relative[name][query] > number(targets["regression_fraction"])
                ):
                    reasons.append("regression_fraction")
            elif name != control and targets["regression_fraction"] is not None:
                reasons.append("unknown_control_latency")
        if reasons:
            rejected[name] = sorted(set(reasons))
        else:
            valid[name] = row

    def vector(row):
        return [number(row["cost"]), *(number(row["latency_ms"][q]) for q in queries)]

    def dominates(other, row):
        a, b = vector(other), vector(row)
        return a != b and all(x <= y for x, y in zip(a, b, strict=True))

    frontier = [
        name
        for name, row in valid.items()
        if not any(dominates(other, row) for other in valid.values())
    ]
    choice = control if control in valid else None
    if frozen and valid:
        ceiling = min(number(c["cost"]) for c in valid.values()) + number(manifest["uncertainty"])
        choice = min(
            (n for n, c in valid.items() if number(c["cost"]) <= ceiling),
            key=lambda n: (
                number(valid[n]["services"]),
                number(valid[n]["retained_bytes"]),
                number(valid[n]["cost"]),
                n,
            ),
        )
    for name in valid:
        if name != choice:
            rejected[name] = ["cost_or_tie_break" if frozen else "targets_unknown"]
    best = min(
        (n for n in rejected if by_name[n].get("cost") is not None),
        key=lambda n: number(by_name[n]["cost"]),
        default=None,
    )
    return dict(
        choice=choice,
        targets_known=frozen,
        frontier=frontier,
        rejected=rejected,
        best_rejected=best,
        latency_deltas=relative,
        manifest_sha256=digest(manifest),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    invoice = commands.add_parser("price")
    invoice.add_argument("card", type=Path)
    invoice.add_argument("ledger", type=Path)
    selection = commands.add_parser("select")
    selection.add_argument("manifest", type=Path)
    selection.add_argument("candidates", type=Path)
    sweep = commands.add_parser("sweep")
    sweep.add_argument("card", type=Path)
    sweep.add_argument("receipt", type=Path)
    args = parser.parse_args()
    if args.command == "price":
        result = price(read(args.card), read(args.ledger))
    elif args.command == "select":
        result = select(read(args.manifest), read(args.candidates))
    else:
        from scripts.retention_scenarios import scenarios

        result = scenarios(read(args.card), read(args.receipt))
        for row in result["sweep"]:
            print(row["profile"], row["days"], row["accesses"], row["costs"], file=sys.stderr)
    print(json.dumps(result, default=str, sort_keys=True))


if __name__ == "__main__":
    main()
