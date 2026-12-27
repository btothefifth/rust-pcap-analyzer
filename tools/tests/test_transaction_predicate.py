"""Search the synthetic fixture's independent answer rows, without a projection database."""

import json
import unittest
from itertools import product
from pathlib import Path

from tools.desktop.investigation import predicate
from tools.desktop.investigation.common import Problem, canonical, digest
from tools.schemas import Validator

ROOT = Path(__file__).resolve().parents[2]
ORACLE = ROOT / "fixtures/semantics/modbus_transaction_search.expected.json"
SAMPLES = ROOT / "tools/tests/fixtures/schema_samples"
JOB = SAMPLES / "replay-job.v1.json"
ENTRY = dict(epoch=digest("epoch A"), revision="1")


def job(name):
    return dict(
        key=digest(["job", name]),
        inputs=dict(
            session=digest(name),
            receipts=[dict(member=0, sha256=digest("source"))],
            gaps=[],
        ),
    )


def pairs(*kinds):
    """Matched rows with replies of these kinds."""
    return [dict(association=kind) for kind in kinds]


def golden():
    return predicate.coverage(
        json.loads(JOB.read_bytes()),
        "projected",
        entry=ENTRY,
        matched=pairs("verified", "candidate"),
        unknown_predicate=1,
        time_unknown=True,
        undecoded=["missing_capture_bytes", "conflicting_capture_bytes"],
    )


class Predicates(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.oracle = json.loads(ORACLE.read_bytes())
        cls.items = {}
        for name, session in cls.oracle["sessions"].items():
            scope = dict(
                section=0, interface=0, link_interface=None, vlans=[session["vlan"]], tunnel_path=[]
            )
            cls.items[name] = [
                dict(
                    row,
                    id=digest([name, i]),
                    capture_point="lab",
                    scope=scope,
                    server=dict(address=session["server"], port=session["server_port"]),
                    unit_id=session["unit_id"],
                    source_function=session["function"],
                    association="none" if name == "unpaired" else "verified",
                    framing="verified",
                    request_time_ns=session["request_time_ns"],
                )
                for i, row in enumerate(session["rows"])
            ]

    def test_wire_query_oracle_and_no_implicit_port_filter(self):
        compiled = predicate.compile_query(self.oracle["query"])
        matches = []
        coverage = []
        for name, items in self.items.items():
            results = [compiled(row) for row in items]
            matches.extend(
                dict(session=name, ordinal=row["ordinal"]) for row in items if compiled(row)
            )
            coverage.append(
                predicate.coverage(
                    job(name),
                    "projected",
                    entry=ENTRY,
                    matched=[row for row, held in zip(items, results, strict=True) if held],
                    unknown_predicate=results.count(None),
                    undecoded=self.oracle["sessions"][name]["undecoded"],
                )
            )
        self.assertEqual(matches, self.oracle["matches"])
        result = predicate.summary(coverage)
        self.assertEqual(result["counts"]["matched"], 3)
        self.assertEqual(result["counts"]["verified_pairs"], 3)
        self.assertEqual(result["counts"]["unknown_predicate"], 0)
        self.assertEqual(result["counts"]["evaluated_with_undecoded_regions"], 2)
        self.assertEqual(result["reasons"], ["conflicting_capture_bytes", "missing_capture_bytes"])
        self.assertEqual(result["coverage"], "incomplete")
        less_specific = dict(self.oracle["query"])
        del less_specific["server_port"]
        self.assertEqual(result["counts"]["evaluated"], len(self.oracle["sessions"]))
        # The nonstandard FC4 session has no projected row in the default profile.
        # Simulate a decoded FC6 on its port to test only the explicit filter.
        row = self.items["fc6"][0]
        port = self.oracle["sessions"]["nonstandard"]["server_port"]
        alternative = dict(row, server=dict(row["server"], port=port))
        self.assertTrue(predicate.compile_query(less_specific)(alternative))
        self.assertFalse(compiled(alternative))

    def test_exact_device_uses_capture_point_logical_interface_vlan_stack_and_tunnel(self):
        row = self.items["fc6"][0]
        device = {k: row[k] for k in ("capture_point", "scope", "unit_id", "server")}
        matches = predicate.compile_query({"device": device})
        self.assertTrue(matches(row))
        tags = [10, 20]
        for name in ("other_server", "other_unit", "other_vlan"):
            self.assertFalse(matches(self.items[name][0]))
        for change in (
            {"section": 1},
            {"interface": 2},
            {"link_interface": 1},
            {"vlans": tags},
            {"tunnel_path": ["wlan:000102030405"]},
        ):
            self.assertFalse(matches(dict(row, scope=dict(row["scope"], **change))))
        self.assertFalse(matches(dict(row, capture_point="lab2")))
        stacked = dict(row, scope=dict(row["scope"], vlans=tags))
        self.assertFalse(predicate.compile_query({"vlan": 10})(stacked))
        self.assertTrue(predicate.compile_query({"vlans": [10, 20]})(stacked))
        self.assertFalse(predicate.compile_query({"vlans": [20, 10]})(stacked))

    def test_unpaired_read_and_full_three_valued_truth_tables(self):
        row = self.items["unpaired"][0]
        self.assertIsNone(predicate.compile_query({"operation": "read", "address": 100})(row))
        self.assertIsNone(predicate.compile_query({"address_ne": 100})(row))
        self.assertIsNone(predicate.compile_query({"request_time_ns_gt": "0"})(row))
        terms = [{"operation": "write"}, {"address": 100}, {"operation": "read"}]
        ordered = [False, None, True]
        for left, right in product(range(3), repeat=2):
            both = predicate.compile_query({"and": [terms[left], terms[right]]})
            either = predicate.compile_query({"or": [terms[left], terms[right]]})
            self.assertIs(both(row), ordered[min(left, right)])
            self.assertIs(either(row), ordered[max(left, right)])
            self.assertIs(predicate.compile_query({"not": terms[left]})(row), ordered[2 - left])

    def test_typed_literals_rejected_before_any_candidates(self):
        for bad in (-1, 65536):
            with self.assertRaisesRegex(Problem, "query_literal_out_of_range"):
                predicate.compile_query({"or": [{}, {"value_gt": bad}]})
        nested = {}
        for _ in range(9):
            nested = {"not": nested}
        for invalid in (
            nested,
            {"or": [{}] * 64},
            {"and": []},
            {"value": True},
            {"value_gt": "2500"},
            {"value": 1.0},
            {"value": None},
            {"address_gt": False},
            {"unit_id": 256},
            {"server": "example.org"},
            {"server_port": -1},
            {"vlan": 4096},
            {"vlans": [False]},
            {"operation": "WRITE"},
            {"operation_ge": "write"},
            {"map_value": "NaN"},
            {"map_value": "1/0"},
            {"map_value": "1e100000"},
            {"revision": "01"},
            {"request_time_ns": "-0"},
            {"epoch": "not-a-digest"},
            {"device": {}},
            {"scope": {"section": 0}},
            {"payload": "ignored"},
            {"or": [{"map_name": "x" * 17000}]},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(Problem):
                predicate.compile_query(invalid)
        for value in (0, 65535):
            self.assertTrue(predicate.compile_query({"value": value})({"value": value}))
        self.assertTrue(predicate.compile_query({"first_frame_gt": "9"})({"first_frame": "10"}))
        self.assertTrue(
            predicate.compile_query({"request_time_ns_le": "-2"})({"request_time_ns": "-11"})
        )

    def test_the_time_of_a_row_is_that_of_its_message(self):
        times = dict(request_time_ns="5", response_time_ns="9")
        early, late = {"time_ns_lt": "7"}, {"time_ns_ge": "7"}
        for row, relation, asks in (
            (dict(operation="write"), "items", True),
            (dict(operation="read"), "items", False),
            (dict(operation="read", role="request"), "exchanges", True),
            (dict(operation="write", role="response"), "exchanges", False),
        ):
            with self.subTest(row=row):
                tests = [predicate.compile_query(where, relation) for where in (early, late)]
                self.assertEqual([test(row | times) for test in tests], [asks, not asks])
                # That of the other message is no substitute.
                alone = dict(times, **{predicate.message_time(row): None})
                self.assertEqual([test(row | alone) for test in tests], [None, None])
        for bad in (5, "05", str(2**127), None):
            with self.assertRaises(Problem):
                predicate.compile_query({"time_ns": bad})

    def test_exact_map_values_and_floating_point_are_distinct_from_wire(self):
        row = self.items["fc6"][0]
        before = canonical(row)
        model = dict(
            row_id=row["id"],
            value="9007199254740993/2",
            conversion="exact_rational",
            map_id="pump",
            version="2",
            unit="rpm",
            name="speed",
        )
        query = predicate.compile_query(
            dict(
                map_id="pump", map_version="2", map_name="speed", map_unit="rpm", map_value_gt=2**52
            )
        )
        self.assertIsNone(query(row))
        self.assertTrue(query(row, [model]))
        self.assertFalse(
            query(
                row, dict(model, value="4503599627370496", conversion="binary_float_with_rounding")
            )
        )
        self.assertTrue(
            predicate.compile_query({"map_value": "0.1"})(row, dict(model, value="1/10"))
        )
        self.assertTrue(
            predicate.compile_query({"map_value": "1/3"})(row, dict(model, value="1/3"))
        )
        self.assertFalse(
            predicate.compile_query({"map_value": "0.3333333333333333"})(
                row, dict(model, value="1/3")
            )
        )
        self.assertTrue(
            predicate.compile_query({"map_value": "1/3"})(
                row,
                dict(model, value="0.3333333333333333", conversion="binary_float_with_rounding"),
            )
        )
        for value in (None, "NaN", "inf"):
            self.assertIsNone(
                query(row, dict(model, value=value, conversion="binary_float_with_rounding"))
            )
        with self.assertRaisesRegex(Problem, "invalid_projection"):
            query(row, dict(model, row_id=digest("other row")))
        self.assertTrue(predicate.compile_query({"value": 2600})(row, model))
        self.assertEqual(canonical(row), before)


class Coverage(unittest.TestCase):
    def test_schema_and_receipts_of_golden_case(self):
        row = golden()
        schema = json.loads((ROOT / "docs/schemas/search-coverage.v1.schema.json").read_bytes())
        validator = Validator(schema)
        self.assertEqual(validator.errors(row), [])
        self.assertEqual(canonical(row) + b"\n", (SAMPLES / "search-coverage.v1.json").read_bytes())
        self.assertEqual([pin["member"] for pin in row["receipts"]], [1, 3])
        self.assertEqual([pin["member"] for pin in row["gaps"]], [2])
        for status in ("projected", "pending", "stale", "unavailable"):
            reason = "replay_failed" if status == "unavailable" else None
            record = predicate.coverage(job("a"), status, reason=reason, entry=ENTRY)
            self.assertEqual(validator.errors(record), [])
        for change in (
            {"status": "stale"},
            {"status": "pending"},
            {"status": "unavailable"},
            {"reason": "member_missing"},
            {"receipts": []},
            {"undecoded_count": 0},
        ):
            self.assertTrue(validator.errors(dict(row, **change)))

    def test_available_complete_and_replay_budget(self):
        def count(remaining, budget):
            records = []
            for n in range(5):
                if n < 5 - remaining:
                    status = "projected"
                else:
                    status = "unavailable" if budget else "pending"
                records.append(
                    predicate.coverage(
                        job(n),
                        status,
                        entry=ENTRY,
                        reason="budget_exhausted" if status == "unavailable" else None,
                        time_unknown=n == 0,
                        matched=pairs("verified") if n == 0 and status == "projected" else (),
                    )
                )
            return predicate.summary(records, exhausted=budget)

        available = count(3, False)
        self.assertEqual(
            available,
            dict(
                counts=dict(
                    candidates=5,
                    parts=0,
                    evaluated=2,
                    matched=1,
                    verified_pairs=1,
                    candidate_pairs=0,
                    ambiguous_pairs=0,
                    pending=3,
                    unavailable=0,
                    stale_excluded=0,
                    time_unknown=1,
                    evaluated_with_undecoded_regions=0,
                    unknown_predicate=0,
                ),
                completeness=dict(
                    execution="incomplete",
                    decoding="complete",
                    predicate="complete",
                    association="complete",
                    capture="complete",
                ),
                coverage="incomplete",
                reasons=["pending"],
            ),
        )
        complete = count(0, False)
        self.assertEqual(complete["coverage"], "complete")
        self.assertEqual(complete["counts"]["evaluated"], 5)
        budget = count(2, True)
        self.assertEqual(budget["counts"]["evaluated"], 3)
        self.assertEqual(budget["counts"]["unavailable"], 2)
        self.assertEqual(budget["reasons"], ["budget_exhausted"])
        self.assertEqual(count(0, True)["coverage"], "incomplete")

    def test_epoch_identity_and_distinct_item_and_region_counts(self):
        first = predicate.coverage(
            job("s"),
            "projected",
            entry=ENTRY,
            undecoded=["missing_capture_bytes", "missing_capture_bytes"],
            matched=pairs("verified", "candidate", "ambiguous", "none"),
            unknown_predicate=2,
        )
        second = predicate.coverage(job("s"), "stale", entry=dict(ENTRY, epoch=digest("epoch B")))
        third = predicate.coverage(
            job("q"), "unavailable", entry=ENTRY, reason="source_quarantined"
        )
        self.assertEqual(first["undecoded_count"], 2)
        result = predicate.summary([first, second, third])
        self.assertEqual(
            result["reasons"], ["missing_capture_bytes", "source_quarantined", "stale_excluded"]
        )
        counts = result["counts"]
        self.assertEqual(counts["matched"], 4)
        self.assertEqual([counts[name] for name in predicate.PAIRS], [1, 1, 1])
        self.assertEqual(counts["unknown_predicate"], 2)
        self.assertEqual((result["counts"]["candidates"], result["counts"]["parts"]), (3, 0))
        self.assertEqual(result["counts"]["evaluated_with_undecoded_regions"], 1)
        with self.assertRaisesRegex(Problem, "invalid_projection"):
            predicate.summary([first, first])
        for invalid in (
            dict(status="pending", matched=pairs("verified")),
            dict(status="unavailable"),
            dict(status="stale", undecoded=["chain_gap"]),
            dict(status="novel"),
        ):
            with self.assertRaisesRegex(Problem, "invalid_projection"):
                predicate.coverage(job("s"), entry=ENTRY, **invalid)

    def test_a_complete_search_still_says_what_is_uncertain(self):
        """Doing all of the work, reading all of the traffic, deciding each filter and knowing
        whose reply it is are four things. One of them says nothing of the others."""

        def doubts(*records, **ended):
            result = predicate.summary(records, **ended)
            return {k for k, v in result["completeness"].items() if v != "complete"}

        def searched(name="s", **found):
            return predicate.coverage(job(name), "projected", entry=ENTRY, **found)

        self.assertEqual(doubts(searched(matched=pairs("verified", "none"))), set())
        for kind in ("candidate", "ambiguous"):
            self.assertEqual(doubts(searched(matched=pairs("verified", kind))), {"association"})
        self.assertEqual(doubts(searched(unknown_predicate=1)), {"predicate"})
        self.assertEqual(doubts(searched(undecoded=["missing_capture_bytes"])), {"decoding"})
        self.assertEqual(doubts(searched(), exhausted=True), {"execution"})
        self.assertEqual(doubts(searched(), gaps=True), {"decoding"})
        for status, reason, doubt in (
            ("pending", None, "execution"),
            ("stale", None, "execution"),
            ("unavailable", "replay_failed", "decoding"),
        ):
            other = predicate.coverage(job("other"), status, reason=reason, entry=ENTRY)
            self.assertEqual(doubts(searched(), other), {doubt})
