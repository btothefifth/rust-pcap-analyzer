"""Independent arithmetic for rates, cache recovery and deployment selection."""

import copy
import json
import unittest
from decimal import Decimal

from scripts import bench_graph, retention_scenarios
from scripts import storage_cost as cost
from tools.tests import ROOT


def example():
    return json.loads((ROOT / "scripts/example_rates.json").read_text())


class Billing(unittest.TestCase):
    def setUp(self):
        self.card = example()
        rates = self.card["rates"]
        rates["storage"].update(price="2", minimum_days=30)
        rates["get"].update(price="0.01", round_up=10, included=15)
        rates["transfer"].update(price="0.50")
        source = dict(
            id="source",
            unit="GiB-month",
            rate="storage",
            kind="fixed",
            quantity=cost.GIB,
            days=7,
            basis="measured",
            retained=True,
            generation="1",
            **{"class": "source"},
        )
        request = dict(
            id="queries",
            unit="request",
            rate="get",
            kind="marginal",
            quantity=11,
            count=2,
            basis="measured",
        )
        self.ledger = dict(
            schema=cost.LEDGER,
            as_of="2026-01-01",
            items=[
                source,
                dict(source, id="old-version", generation="0", retained=False, days=45),
                request,
                dict(request, id="restore", quantity=1, count=1),
                dict(request, id="egress", rate="transfer", unit="GB", quantity=10**9, count=1),
                dict(
                    request,
                    id="migration",
                    kind="fixed",
                    quantity=100,
                    count=1,
                    amortize_months=10,
                    basis="estimate",
                ),
            ],
            retained_bytes=cost.GIB,
            capture_bytes=cost.GIB,
            input_byte_days=cost.GIB * 30,
            observations=1_000_000,
            successful_queries=500,
            fetched_bytes=24,
            useful_bytes=6,
        )

    def test_included_once_observed_vs_billed_and_amortization(self):
        report = cost.price(self.card, self.ledger)
        # 2 + 3 for storage, (40+10-15)*.01 requests, .50 egress, 1/10 migration.
        self.assertEqual(report["total"], Decimal("5.95"))
        self.assertEqual(
            report["known_subtotals"], dict(fixed=Decimal("5.1"), marginal=Decimal(".85"))
        )
        self.assertEqual(report["normalized"]["thousand_successful_queries"], Decimal("11.90"))
        self.assertEqual(report["normalized"]["input_gib_month"], Decimal("5.95"))
        self.assertEqual(report["amplification"], dict(retained=1, derived=0, read=4))
        self.assertEqual(report["charges"][2]["observed"], 22)
        self.assertEqual(report["charges"][2]["billed_units"], 25)
        self.assertEqual(report["estimates"], ["migration"])

    def test_unknown_rates_denominators_and_limits(self):
        del self.card["rates"]["transfer"]
        self.ledger.update(capture_bytes=0, useful_bytes=0)
        result = cost.price(self.card, self.ledger)
        self.assertIsNone(result["total"])
        self.assertEqual(result["missing"], ["egress"])
        self.assertEqual(set(result["amplification"].values()), {None})
        for bad in (
            dict(as_of="2101-01-01"),
            dict(retained_bytes=0),
            dict(items=self.ledger["items"] * 2),
        ):
            with self.assertRaises(ValueError):
                cost.price(self.card, self.ledger | bad)

    def test_storage_rounds_exact_byte_days_once(self):
        self.card["rates"]["storage"].update(minimum_days=0, round_up=1)
        self.ledger["items"][0].update(days=5, quantity=18 * cost.GIB)
        self.ledger.update(retained_bytes=18 * cost.GIB)
        charge = cost.price(self.card, self.ledger)["charges"][0]
        self.assertEqual((charge["billed_units"], charge["cost"]), (3, 6))

    def test_crossover(self):
        self.assertEqual(cost.crossover(12, Decimal("0.003")), 4000)
        self.assertEqual(cost.crossover(13, 2), 7)
        self.assertEqual(cost.crossover(0, 0), 0)
        self.assertIsNone(cost.crossover(1, 0))
        self.assertIsNone(cost.crossover(1, -1))

    def test_sweep_excludes_pinned_detail_and_lost_dependencies(self):
        def trial(n, hit=False):
            return dict(
                key=str(n),
                manifest_sha256=str(n),
                session=n,
                cache_hit=hit,
                elapsed_ns=20,
                cpu_ns=15,
                read_bytes=55,
            )

        receipt = dict(
            schema="pcap-evidence.graph-workspace-benchmark.v1",
            verified_evidence_ns=10,
            snapshot=dict(snapshot="pin"),
            capture_bytes=100,
            stored_source=dict(allocated=128),
            producers=dict(allocated=10),
            trace=[0, 1],
            policies={
                name: dict(
                    build=[trial(n) for n in range(keep)],
                    trials=[trial(n, n < keep) for n in range(2)],
                    retained=dict(allocated=1000 + 10 * keep),
                )
                for name, keep in (("replay", 0), ("selected", 1), ("retained", 2))
            },
        )
        card = example()
        card["scenario"]["pinned_sessions"] = [0]
        report = retention_scenarios.scenarios(card, receipt)
        self.assertEqual(len(report["sweep"]), 18)
        self.assertEqual(report["excluded"], {"replay": "pinned_detail"})
        self.assertEqual(
            report["illustrative_layouts"]["maintained_summary"]["break_even_vs_scan"], 4000
        )
        profile = next(iter(card["scenario"]["profiles"].values()))
        profile["idle_hours_per_day"] = 2
        expected = retention_scenarios.scenarios(card, receipt)["sweep"]
        profile["idle_hours_per_day"] = "2"
        self.assertEqual(retention_scenarios.scenarios(card, receipt)["sweep"], expected)
        with self.assertRaises(ValueError):
            retention_scenarios.scenarios(
                card | {"scenario": card["scenario"] | {"days": [True]}}, receipt
            )
        card["scenario"]["replay_dependencies_retained"] = False
        self.assertEqual(
            retention_scenarios.scenarios(card, receipt)["excluded"]["selected"],
            "missing_replay_dependencies",
        )
        receipt["policies"]["retained"]["trials"][0]["manifest_sha256"] = "changed"
        with self.assertRaises(ValueError):
            retention_scenarios.scenarios(card, receipt)


class Selection(unittest.TestCase):
    def setUp(self):
        limits = dict(
            latency_ms={"exact": 10},
            ingest_mib_s=1,
            readers=2,
            retention_days=7,
            lag_ms=3,
            peak_bytes=5000,
            recovery_ms=9,
            regression_fraction=0.1,
        )
        self.manifest = dict(targets=copy.deepcopy(limits), control="sqlite", uncertainty="0.10")
        row = dict(limits, **dict.fromkeys(cost.CHECKS, True), services=0, retained_bytes=2000)
        self.rows = [
            dict(row, name="sqlite", cost=5),
            dict(row, name="server", services=1, cost="4.92"),
            dict(row, name="summary", cost=4, latency_ms={"exact": 9}),
            dict(row, name="incorrect", cost=1, evidence_verified=False),
        ]

    def test_unknown_targets_and_safety_veto(self):
        self.manifest["targets"]["peak_bytes"] = None
        result = cost.select(self.manifest, self.rows)
        self.assertEqual(result["choice"], "sqlite")
        self.assertEqual(result["frontier"], ["summary"])
        self.assertEqual(result["rejected"]["incorrect"], ["evidence_verified"])

    def test_qualified_choice_and_service_tie_break(self):
        self.assertEqual(cost.select(self.manifest, self.rows)["choice"], "summary")
        self.rows[2]["recovery_ms"] = 10
        self.assertEqual(cost.select(self.manifest, self.rows)["choice"], "sqlite")
        self.rows[0]["within_limits"] = False
        self.assertEqual(cost.select(self.manifest, self.rows)["choice"], "server")

    def test_graph_join_experiment_checks_repetition_and_hubs(self):
        import sqlite3
        from contextlib import closing

        pairs = [(0, i) for i in range(1, 250)] + [(1, 4), (2, 3)]
        starts = [0, 1, 3]
        expected = bench_graph.oracle(pairs, starts)
        with closing(sqlite3.connect(":memory:")) as db:
            result = bench_graph.experiment(db, 3 * len(pairs), pairs, starts, expected)
        self.assertEqual(len(result["samples"]), 12)
        self.assertEqual(len(expected[0]), 249)
