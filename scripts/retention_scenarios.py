"""Sensitivity of one evidence cohort to holding time and repeated access."""

from decimal import Decimal

from scripts.storage_cost import LEDGER, crossover, number, price, require
from tools.desktop.investigation.common import digest


def trace_usage(receipt, scenario, profile, policy, days, repeats):
    """Count actual file allocation once. Selected and retained include the initial build."""
    require(type(days) is int and days > 0, "days")
    idle = number(profile["idle_hours_per_day"])
    require(idle <= 24, "idle hours")
    trial = receipt["policies"][policy]
    sources = receipt["stored_source"]["allocated"]
    producers = receipt["producers"]["allocated"]
    fixed = trial["retained"]["allocated"]
    items = []
    for role, size in (
        ("source", sources),
        ("producer", producers),
        ("workspace", fixed - sources),
    ):
        items.append(
            dict(
                id=role,
                rate="storage",
                unit="GiB-month",
                kind="fixed",
                quantity=size,
                generation=receipt["snapshot"]["snapshot"],
                days=days,
                basis="estimate",
                retained=True,
                **{"class": "source" if role == "source" else "derived"},
            )
        )
    items.append(
        dict(
            id="idle",
            rate="idle",
            unit="hour",
            quantity=str(idle * days),
            basis="estimate",
            kind="fixed",
        )
    )
    samples = trial["trials"]
    for phase, rows, count in (("fixed", trial["build"], 1), ("marginal", samples, repeats)):
        for i, sample in enumerate(rows):
            key = f"{phase}-{i}"
            items.append(
                dict(
                    id=key,
                    rate="cpu",
                    unit="cpu-second",
                    kind=phase,
                    count=count,
                    quantity=str(number(sample["cpu_ns"]) / 10**9),
                    basis="estimate",
                )
            )
            # Logical local rchar bytes include pipes. Only an explicit assumption
            # about remote retrieval is allowed to generate billable traffic.
            if profile["objects"]:
                mode = "hit" if sample["cache_hit"] else "miss"
                for metric, unit in (("get", "request"), ("transfer", "GB")):
                    items.append(
                        dict(
                            id=f"{key}-{metric}",
                            rate=metric,
                            unit=unit,
                            kind=phase,
                            count=count,
                            quantity=profile["objects"][mode][metric],
                            basis="estimate",
                        )
                    )
    return dict(
        schema=LEDGER,
        as_of=scenario["as_of"],
        items=items,
        capture_bytes=receipt["capture_bytes"],
        retained_bytes=fixed + producers,
        input_byte_days=receipt["capture_bytes"] * days,
        observations=len(set(receipt["trace"])),
        successful_queries=len(samples) * repeats,
        fetched_bytes=sum(t["read_bytes"] for t in samples) * repeats,
        useful_bytes=0,
    )


def scenarios(card, receipt):
    require(receipt["schema"] == "pcap-evidence.graph-workspace-benchmark.v1", "receipt")
    settings = card["scenario"]
    require(receipt["trace"] and receipt["verified_evidence_ns"] > 0, "verified trace")
    identities = {}
    sessions = {}
    require(set(settings["pinned_sessions"]) <= set(receipt["trace"]), "unknown pin")
    require(type(settings["replay_dependencies_retained"]) is bool, "dependency policy")
    eligible, excluded = [], {}
    for policy, run in receipt["policies"].items():
        require([t["session"] for t in run["trials"]] == receipt["trace"], "trace order")
        for sample in run["build"] + run["trials"]:
            sha = sample["manifest_sha256"]
            require(identities.setdefault(sample["key"], sha) == sha, "replay identity")
        for sample in run["trials"]:
            key = sample["key"]
            require(sessions.setdefault(sample["session"], key) == key, "session identity")
        kept = {s["key"] for s in run["build"]}
        needed = {s["key"] for s in run["trials"] if s["session"] in settings["pinned_sessions"]}
        if not needed <= kept:
            excluded[policy] = "pinned_detail"
        elif any(s["key"] not in kept for s in run["trials"]) and (
            not settings["replay_dependencies_retained"]
        ):
            excluded[policy] = "missing_replay_dependencies"
        else:
            eligible.append(policy)
    sweep = []
    for name, profile in settings["profiles"].items():
        for days in settings["days"]:
            for repeats in settings["trace_repetitions"]:
                require(type(repeats) is int and repeats > 0, "repetitions")
                costs, trials = {}, {}
                accesses = len(receipt["trace"]) * repeats
                for policy in eligible:
                    ledger = trace_usage(receipt, settings, profile, policy, days, repeats)
                    charged = price(card, ledger)
                    costs[policy] = charged["total"]
                    measured = receipt["policies"][policy]["trials"]
                    trials[policy] = dict(
                        fixed=charged["known_subtotals"]["fixed"],
                        per_access=charged["known_subtotals"]["marginal"] / accesses,
                        missing=charged["missing"],
                        ledger_sha256=charged["ledger_sha256"],
                        retained_bytes=charged["bytes"]["retained"],
                        estimated_elapsed_ns=sum(t["elapsed_ns"] for t in measured) * repeats,
                        hits=sum(t["cache_hit"] for t in measured) * repeats,
                    )
                # A free allowance can make a linear extrapolation incorrect.
                if costs.get("replay") is not None and all(
                    number(rate["included"]) == 0 for rate in card["rates"].values()
                ):
                    base = trials["replay"]
                    for policy, trial in trials.items():
                        if costs[policy] is not None:
                            trial["break_even_vs_replay"] = crossover(
                                trial["fixed"] - base["fixed"],
                                base["per_access"] - trial["per_access"],
                            )
                sweep.append(
                    dict(profile=name, days=days, accesses=accesses, costs=costs, trials=trials)
                )
    # Independent illustrative scan model. These inputs do not measure any engine.
    layouts = settings["layout_examples"]
    estimates = {}
    for name, row in layouts.items():
        fixed, variable = number(row["fixed"]), number(row["per_query"])
        estimates[name] = dict(
            break_even_vs_scan=crossover(
                fixed - number(layouts["parquet_scan"]["fixed"]),
                number(layouts["parquet_scan"]["per_query"]) - variable,
            ),
            totals={str(n): fixed + Decimal(n) * variable for n in settings["layout_queries"]},
        )
    return dict(
        schema="pcap-evidence.retention-scenarios.v1",
        receipt_sha256=digest(receipt),
        rate_card_sha256=digest(card),
        currency=card["currency"],
        assumptions=settings,
        excluded=excluded,
        sweep=sweep,
        illustrative_layouts=estimates,
    )
