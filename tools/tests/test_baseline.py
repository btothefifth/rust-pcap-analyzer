"""Native baseline comparisons on a synthetic, timestamped Modbus conversation."""

import tempfile
import threading
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from scripts import timeline_fixture as fixture
from tools.desktop.investigation import baseline, case_reader, casefile, retention
from tools.desktop.investigation import baseline_rules as rules
from tools.desktop.investigation.common import Problem, canonical, digest, read
from tools.desktop.workspace import Workspace
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.native import binary

SAMPLES = ROOT / "tools/tests/fixtures/schema_samples"
RULES = read(SAMPLES / "baseline-rules.v1.json")
TIMES = [fixture.START + i * fixture.SECOND for i in range(5)]


def capture(normal=False):
    c = fixture.Capture()
    c.start("pump")
    for i, v in enumerate((100, 150, 150, 80, 150 if normal else 500)):
        c.now = TIMES[i] + 10**7
        c.exchange("pump", str(i), "0300640001", f"0302{v:04x}")
        for j in range(1 if i < 4 else 2):
            c.exchange("pump", f"{i}-{j}", "06006409c4", "06006409c4")
    c.end("pump")
    if normal:
        return bytes(c.raw)
    # The last request is both the third write and the only FC23.
    with patch.object(fixture, "CLIENT", bytes([192, 0, 2, 3])):
        c.start("second")
        c.exchange("second", "new", "17006400010007000102009c", "17020064")
        c.end("second")
    return bytes(c.raw)


def validator(name):
    return Validator(read(rules.SCHEMAS / (name + ".schema.json")))


class Baseline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        source = root / "captures"
        source.mkdir()
        (source / "map.json").write_bytes(canonical(fixture.model()))
        (source / "sample.pcap").write_bytes(capture())
        cls.ws = Workspace(root / "ws", source, binary().parent, max_bytes=400 << 20)
        cls.ws.call("import", dict(path="sample.pcap", capture_point="local"))
        cls.pin = cls.ws.call("refresh", dict(register_map="map.json"))["snapshot"]
        cls.request = dict(snapshot=cls.pin, rules=RULES)
        cls.run1 = cls.ws.call("baseline-run", cls.request)
        cls.alerts = {r["rule"]["id"]: r for r in cls.run1["results"] if r["alert"]}

    def test_native_alerts_and_evidence(self):
        self.assertEqual(set(self.alerts), set(rules.REASONS))
        self.assertEqual(validator("anomaly-run.v1").errors(self.run1), [])
        self.assertEqual(self.ws.call("baseline-run", self.request), self.run1)
        rate = self.alerts["write_rate"]
        self.assertEqual((rate["baseline"], rate["observed"], rate["evidence_count"]), (1, 3, 3))
        self.assertEqual(self.alerts["new_function_code"]["feature_key"]["function"], 23)
        self.assertEqual(self.alerts["new_peer"]["observed"], 1)
        self.assertEqual(self.alerts["process_range"]["observed"]["maximum"], "5")
        for result in self.run1["results"]:
            self.assertEqual(result["denominator"], 4)
            self.assertEqual(
                result["coverage"]["baseline"], dict(unknown=0, partial=0, covered=4, uncovered=[])
            )
            if not result["alert"]:
                self.assertEqual(result["outcome"], "no_alert")
            for e in result["evidence"]:
                detail = self.ws.call("topology", dict(snapshot=self.pin, edge=e["edge"]))
                self.assertIn(e["link"], [d["link"] for d in detail["sessions"]])
                opened = self.ws.call("open", dict(snapshot=self.pin, link=e["link"]))
                (b,) = [
                    b
                    for b in opened["bundles"]
                    if int(b["flow"]) == e["flow"] and int(b["transaction"]) == e["transaction"]
                ]
                self.assertTrue(set(e["references"]) <= {r["sha256"] for r in b["references"]})
        self.assertNotRegex(canonical(self.run1).decode(), r"attack|malicious|intent")

    def test_synthetic_labels(self):
        # Independent expected outcomes by feature key for the held-out bin.
        new_peer = baseline.topology_graph.endpoint_id(
            "local",
            dict(section=0, interface=0, vlans=[], tunnel_path=[], link_interface=None),
            "192.0.2.3",
        )
        scored = {feature: [] for feature in rules.REASONS}
        for row in self.run1["results"]:
            key = row["feature_key"]
            feature = row["rule"]["feature"]
            label = {
                "new_peer": key.get("peer") == new_peer,
                "new_function_code": key.get("function") == 23,
                "write_rate": True,
                "process_range": key.get("address") == 100,
            }[feature]
            scored[feature].append((label, row["outcome"] == "alert"))
        for feature, pairs in scored.items():
            true_positive = pairs.count((True, True))
            self.assertEqual(true_positive, 1, feature)
            self.assertEqual(pairs.count((False, True)), 0, feature)
            self.assertEqual(pairs.count((True, False)), 0, feature)
        # Keep both writes in the comparison bin, exactly at the threshold.
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        src = root / "inputs"
        src.mkdir()
        (src / "normal.pcap").write_bytes(capture(normal=True))
        (src / "map.json").write_bytes(canonical(fixture.model()))
        ws = Workspace(root / "normal", src, binary().parent, max_bytes=400 << 20)
        ws.call("import", dict(path="normal.pcap", capture_point="local"))
        pin = ws.call("refresh", dict(register_map="map.json"))["snapshot"]
        normal = ws.call("baseline-run", dict(self.request, snapshot=pin))
        self.assertEqual({r["rule"]["feature"] for r in normal["results"]}, set(scored))
        self.assertEqual({r["outcome"] for r in normal["results"]}, {"no_alert"})

    def test_exact_native_limits(self):
        results = self.run1["results"]
        limits = dict(
            feature_keys=len(results),
            bins=5 * len(results),
            evidence_links=max(r["evidence_count"] for r in results),
            state_bytes=self.run1["state_bytes"],
            alerts=len(self.alerts),
        )
        actual = self.ws.call("baseline-run", dict(self.request, limits=limits))
        self.assertEqual([r["outcome"] for r in results], [r["outcome"] for r in actual["results"]])
        for name, size in limits.items():
            with (
                self.subTest(name=name),
                self.assertRaisesRegex(Problem, "baseline_limit") as issue,
            ):
                self.ws.call("baseline-run", dict(self.request, limits={name: size - 1}))
            self.assertEqual(issue.exception.artifact, name)

    def test_exclusions_threshold_and_diff(self):
        modified = deepcopy(RULES)
        peer, fn, rate, process = modified["rules"]
        peer["exclusions"] = [dict(peer=self.alerts["new_peer"]["feature_key"]["peer"])]
        fn["exclusions"] = [dict(function=23)]
        rate["exclusions"] = [dict(interval=rate["held_out"])]
        process["version"] += 1
        result = self.ws.call("baseline-run", dict(self.request, rules=modified))
        removed = {}
        for row in result["results"]:
            if row["excluded"] and row["excluded"][0]["removed"]:
                self.assertEqual(row["outcome"], "no_alert")
                removed[row["rule"]["id"]] = row["excluded"][0]["removed"]
        self.assertEqual(removed, dict(new_peer=1, new_function_code=1, write_rate=3))
        old, new = self.run1["run"], result["run"]
        for a, b, outcome in ((old, new, "removed"), (new, old, "added")):
            diff = self.ws.call("baseline-diff", dict(old=a, new=b))
            self.assertEqual(diff["changed_inputs"], ["rules_sha256"])
            self.assertCountEqual(
                [c["outcome"] for c in diff["changes"]], [outcome] * 3 + ["changed"]
            )
        self.assertEqual(self.ws.call("baseline-evict", dict(run=new))["outcome"], "evicted")
        self.assertEqual(self.ws.call("baseline-open", dict(run=old)), self.run1)
        rate["threshold"]["numerator"] = 3
        rate["exclusions"] = []
        other = self.ws.call("baseline-run", dict(self.request, rules=modified))
        self.assertEqual(
            next(r["outcome"] for r in other["results"] if r["rule"]["id"] == "write_rate"),
            "no_alert",
        )

    def test_case_closure_review_and_pin(self):
        r = self.alerts["write_rate"]
        e = r["evidence"][0]
        opened = self.ws.call("open", dict(snapshot=self.pin, link=e["link"]))
        (bundle,) = [
            b
            for b in opened["bundles"]
            if int(b["flow"]) == e["flow"] and int(b["transaction"]) == e["transaction"]
        ]
        ref = dict(run=self.run1["run"], alert=r["alert"])
        selection = dict(link=e["link"], bundle_sha256=bundle["bundle_sha256"], baseline=ref)
        request = dict(snapshot=self.pin, selections=[selection], include_raw_bytes=True)
        receipt = self.ws.call("case-export", request)
        pin = retention.record(self.ws.repo.path, receipt["pin"])
        held = {(d["kind"], d["key"]) for d in pin["dependencies"]}
        self.assertIn(("rule_set", digest(RULES)), held)
        self.assertIn(("anomaly_run", digest(self.run1)), held)
        self.assertEqual(
            self.ws.call("baseline-evict", dict(run=ref["run"]))["outcome"],
            "retained_pinned_by_case",
        )
        original = self.ws.repo.path.parent / receipt["file"]
        with self.assertRaisesRegex(Problem, "invalid_request"):
            baseline.citation(self.ws.repo, dict(e["link"], snapshot=digest("other")), ref, bundle)
        raw = original.read_bytes()
        identity, manifest, files = casefile.unpack(raw)
        name = "findings/0/attachments/" + digest(RULES)
        del files[name]
        _, tampered = casefile.encode(manifest, files)
        with self.assertRaisesRegex(Problem, "closure_claim_unsupported") as issue:
            case_reader.verify(tampered)
        self.assertIn("baseline", issue.exception.details["categories"])
        for label in ("useful", "benign", "unknown", "dismissed"):
            revised = self.ws.call(
                "baseline-review", dict(manifest_sha256=identity, alert=r["alert"], label=label)
            )
            newer = (self.ws.repo.path.parent / revised["file"]).read_bytes()
            _, m, contents = casefile.unpack(newer)
            self.assertEqual(m["previous"], identity)
            self.assertIn(label.encode(), contents["note.txt"])
        self.assertEqual(original.read_bytes(), raw)
        self.assertEqual(self.ws.call("baseline-open", dict(run=ref["run"])), self.run1)
        self.assertEqual(case_reader.verify(raw)["manifest_sha256"], identity)

    def test_budget_and_cancellation_before_publication(self):
        folder = self.ws.repo.path / "baselines"
        before = set(folder.iterdir())
        for limit in (
            "feature_keys",
            "bins",
            "evidence_links",
            "state_bytes",
            "alerts",
            "output_bytes",
            "time_ms",
        ):
            with (
                self.subTest(limit=limit),
                self.assertRaisesRegex(Problem, "baseline_limit") as issue,
            ):
                self.ws.call("baseline-run", dict(self.request, limits={limit: 0}))
            self.assertEqual(issue.exception.artifact, limit)
        with patch.object(baseline, "seal", wraps=baseline.seal) as seal:

            def cancel(*args):
                self.ws.native.flag.set()

            seal.side_effect = cancel
            with self.assertRaisesRegex(Problem, "import_cancelled"):
                self.ws.call("baseline-run", dict(self.request, limits={"alerts": 5}))
        self.assertEqual(set(folder.iterdir()), before)


class Rules(unittest.TestCase):
    def test_resource_boundaries(self):
        flag = threading.Event()
        for name, limit in rules.DEFAULTS.items():
            with self.subTest(name=name):
                budget = rules.Budget({}, flag)
                budget.charge(name, limit)
                with self.assertRaisesRegex(Problem, "baseline_limit") as issue:
                    budget.charge(name)
                self.assertEqual(issue.exception.artifact, name)
        with patch.object(rules.time, "monotonic_ns", side_effect=[0, 1000000, 1000001]):
            budget = rules.Budget(dict(time_ms=1), flag)
            budget.check()
            with self.assertRaisesRegex(Problem, "baseline_limit"):
                budget.check()

    def test_goldens_and_strict_rules(self):
        for name in ("baseline-rules.v1", "anomaly-run.v1"):
            path = SAMPLES / (name + ".json")
            doc = read(path)
            self.assertEqual(path.read_bytes(), canonical(doc) + b"\n")
            self.assertEqual(validator(name).errors(doc), [])
        baseline._check(doc, doc["run"])
        for field, value in (
            ("bin_ns", 0),
            ("threshold", False),
            ("minimum_coverage", {"numerator": 2, "denominator": 1}),
            ("execute", "not data"),
            ("held_out", ["0", "1"]),
        ):
            bad = deepcopy(RULES)
            bad["rules"][0][field] = value
            with self.assertRaises(Problem):
                rules.validate(bad)

    def evaluate(
        self,
        feature,
        times=TIMES,
        *,
        bands=(),
        unknown=False,
        unmapped=False,
        minimum=None,
        other_point=False,
    ):
        rule = next(r for r in RULES["rules"] if r["feature"] == feature)
        if minimum:
            rule = dict(rule, minimum_coverage=dict(numerator=minimum, denominator=4))
        rows = []
        for i, stamp in enumerate(TIMES):
            time = None if unknown and not i else str(stamp)
            rows.append(
                dict(
                    input="a",
                    capture_point="elsewhere" if other_point and i < 4 else "local",
                    scope={},
                    service="service",
                    unit_id=1,
                    operation="read" if feature == "process_range" else "write",
                    address=1,
                    model=None if unmapped else "same",
                    value=None if unmapped else "5",
                    space="holding_register",
                    peer="peer",
                    function=6,
                    request=digest(i),
                    request_ns=time,
                    response_ns=time,
                    evidence={},
                )
            )
        return rules.evaluate(
            dict(rules=[rule]),
            rows,
            {("a", fixture.SECOND, digest({})): (set(times), bands)},
            digest(0),
            rules.Budget({}, threading.Event()),
        )[0]

    def test_coverage_and_boundaries(self):
        def band(kind):
            return [dict(kind=kind, reason="cut", from_ns=str(TIMES[-1]), to_ns=str(TIMES[-1]))]

        for feature in rules.REASONS:
            missing = self.evaluate(feature, TIMES[:-1])
            self.assertEqual(missing["outcome"], "insufficient_data")
            self.assertIsNone(missing["observed"])
            none = self.evaluate(feature, TIMES[-1:])
            self.assertEqual((none["outcome"], none["baseline"]), ("insufficient_data", None))
            self.assertEqual(self.evaluate(feature, TIMES[1:])["outcome"], "partial_scope")
            self.assertEqual(self.evaluate(feature, unknown=True)["outcome"], "partial_scope")
            for kind, expected in (
                ("informational", "no_alert"),
                ("reconstruction-limiting", "insufficient_data"),
                (
                    "pairing-limiting",
                    "insufficient_data" if feature == "process_range" else "no_alert",
                ),
            ):
                self.assertEqual(self.evaluate(feature, bands=band(kind))["outcome"], expected)
        for feature in ("write_rate", "process_range"):
            row = self.evaluate(feature, TIMES[1:], minimum=3)
            self.assertEqual(
                (row["outcome"], row["denominator"], row["baseline_bins"]), ("no_alert", 3, 4)
            )
            self.assertEqual(
                self.evaluate(feature, TIMES[2:], minimum=3)["outcome"], "partial_scope"
            )
        self.assertEqual(self.evaluate("process_range", unmapped=True)["outcome"], "uninterpreted")
        self.assertEqual(self.evaluate("new_peer", other_point=True)["outcome"], "alert")
        gap = dict(
            kind="reconstruction-limiting", reason="chain_gap", from_ns=str(TIMES[-1]), to_ns=None
        )
        row = self.evaluate("write_rate", bands=[gap])
        self.assertEqual(row["coverage"]["held_out"]["unknown"], 1)
        self.assertIsNone(row["observed"])
