"""Process observations from the real indexer, session replay and map producers."""

import json
import os
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

from scripts.timeline_fixture import CHANGE, NAME, START
from tools.desktop.investigation import (
    case_writer,
    drilldown,
    job_key,
    quality,
    snapshots,
    timeline,
    timeline_series,
)
from tools.desktop.investigation.common import Problem, canonical, digest, read
from tools.desktop.workspace import Workspace
from tools.schemas import Validator
from tools.tests.captures import Plant, Site, register, register_map
from tools.tests.native import require_binary

ROOT = Path(__file__).resolve().parents[2]
CAPTURES = ROOT / "fixtures/semantics"
SAMPLE = ROOT / "tools/tests/fixtures/schema_samples/process-timeline.v1.json"
SCHEMA = ROOT / "docs/schemas/process-timeline.v1.schema.json"


def sample(ws, snapshot, name, data, session, folder, alternative=False):
    # Fix example executable and derived identities in this producer test only.
    # The #8 export and #13 evidence references still come from native binaries.
    model = read(CAPTURES / (NAME + ".map.json"))
    if alternative:
        model["maps"][0]["version"] = "alternate"
        model["maps"][0]["holding"][0]["unit"] = "kPa"
    path = folder / "map.json"
    raw = canonical(model)
    path.write_bytes(raw)
    versions = [
        dict(id=m["identifier"], version=m["version"], sha256=digest(model)) for m in model["maps"]
    ]
    analysis = snapshots.analysis(
        {role: digest(["example", role]) for role in job_key.ROLES},
        snapshot["analysis"]["profile_sha256"],
        versions,
    )
    fixed = snapshots.build(
        [data["entry"]], analysis, None, derived={"timeline": timeline.identity()}
    )
    job = job_key.envelope(fixed, data, session)
    out = folder / "out"
    out.mkdir()
    export = drilldown.export(ws.native, data, session, job["key"], out)
    index = data["directory"] / data["runs"]["0"] / "range-index.bin"
    result = dict(
        job,
        export=export,
        replay=drilldown.replay(ws.native, out, job["key"]),
        bundles=case_writer.build(ws.native, out, job["key"], {0: index}, path),
    )
    return timeline.build(
        fixed, {name: data}, [(name, result)], {name: dict(entry=data["entry"], rows=[])}
    )


class TimelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        engine = require_binary(
            unittest.TestCase(), "pcap-session.exe" if os.name == "nt" else "pcap-session"
        )
        ws = cls.ws = Workspace(cls.root / "ws", CAPTURES, engine.parent)
        cls.oracle = read(CAPTURES / (NAME + ".expected.json"))
        name = cls.name = ws.call(
            "import", dict(path=cls.oracle["capture"], capture_point="local")
        )["input"]
        pin = cls.pin = ws.call("refresh", dict(register_map=NAME + ".map.json"))["snapshot"]
        cls.snapshot, cls.inputs = ws.repo.open_snapshot(ws.repo.load(), pin)
        cls.results = []
        for link in ws.call("query", dict(snapshot=pin))["sessions"]:
            job = ws.call("run-job", dict(snapshot=pin, link=link["link"]))
            if job["state"] != "complete":
                raise AssertionError(job)
            result = ws.call("open-job", dict(snapshot=pin, key=job["key"]))
            cls.results.append((name, result))
        cls.views = {name: quality.build(ws, cls.snapshot, cls.inputs[name])}
        cls.report = timeline.build(cls.snapshot, cls.inputs, cls.results, cls.views)
        cls.by_id = {r["id"]: r for r in cls.report["rows"]}
        cls.overlay = {m["row_id"]: m for m in cls.report["interpretations"]}
        cls.plotted = {point for s in cls.report["series"] for point in s["points"]}

    def build(self, **kwargs):
        return timeline.build(self.snapshot, self.inputs, self.results, self.views, **kwargs)

    def rows(self, label):
        tid = self.oracle["exchanges"][label]["tid"]
        return [r for r in self.by_id.values() if r["transaction_id"] == tid]

    def model(self, label):
        return self.overlay[self.rows(label)[0]["id"]]

    def test_readback_change_and_no_echo_causation(self):
        self.assertEqual(
            [self.model(k)["value"] for k in ("prior", "set", "readback")], ["20", "25", "25"]
        )
        reported, change = self.rows("readback")
        self.assertEqual((reported["kind"], change["kind"]), ("value_reported", "change_observed"))
        self.assertEqual(change["before"]["row"], self.rows("prior")[0])
        self.assertEqual(change["before"]["interpretation"]["value"], "20")
        self.assertEqual(change["previous"], self.rows("prior")[0]["id"])
        requested, echo = self.rows("set")
        self.assertEqual(
            (requested["kind"], echo["kind"], echo["basis"]),
            ("write_requested", "write_acknowledged", "address_value_echo"),
        )
        events = next(h["events"] for h in self.report["history"] if h["write"] == requested["id"])
        self.assertEqual([e["status"] for e in events], ["requested", "acknowledged", "read_back"])
        elapsed = int(reported["time"]["unix_ns"]) - int(requested["time"]["unix_ns"])
        self.assertEqual(events[-1]["elapsed_ns"], str(elapsed))
        gap_ids = {
            b["id"]
            for b in self.report["bands"]
            if b["reason"] == "missing_capture_bytes" and b["quality_row_sha256"]
        }
        self.assertEqual(len(gap_ids), 2)
        self.assertTrue(gap_ids <= set(change["intervals"]))
        self.assertTrue(gap_ids <= set(events[-1]["intervals"]))
        earlier = self.build(selector=dict(address=100, time_ns=[str(START), str(START + 10**9)]))
        self.assertNotIn("change_observed", {r["kind"] for r in earlier["rows"]})
        self.assertEqual(earlier["history"][0]["events"][-1]["status"], "acknowledged")
        # Independent control for the raw-word comparison, without altering a bundle.
        later = dict(reported, raw_words=[2501])
        (history,) = timeline_series.derive(
            [requested, echo, later], {}, [], {later["id"]: echo["time"]["unix_ns"]}
        )
        self.assertEqual(history["events"][-1]["status"], "read_back_different")

    def test_readback_requires_a_subsequent_read_request(self):
        write, echo = self.rows("set")
        read = self.rows("readback")[0]
        at = int(write["time"]["unix_ns"])
        for requested in (None, str(at - 1), str(at), str(int(read["time"]["unix_ns"]) + 1)):
            poll = dict(read, id="old")
            (history,) = timeline_series.derive(
                [write, echo, poll, read], {}, [], {"old": requested, read["id"]: str(at + 1)}
            )
            self.assertEqual(
                [e["row"] for e in history["events"]], [write["id"], echo["id"], read["id"]]
            )

    def test_separate_write_paths_and_negative_statuses(self):
        rows = self.rows("fc23")
        self.assertEqual(
            {r["kind"]: r["address"] for r in rows},
            {"write_requested": 7, "write_response_observed": 7, "value_reported": 100},
        )
        self.assertEqual(self.model("multiple")["value"], "65538")
        self.assertEqual(self.model("multiple")["raw_words"], [2, 1])
        self.assertEqual(
            {r["basis"] for r in self.rows("multiple") if "basis" in r}, {"start_quantity_echo"}
        )
        self.assertEqual(self.rows("rejected")[1]["kind"], "write_rejected")
        self.assertEqual(self.rows("rejected")[1]["exception_code"], 2)
        self.assertEqual(self.rows("unanswered")[1]["kind"], "write_unconfirmed")
        for label, reason in (
            ("unpaired", "request_not_observed"),
            ("short", "inconsistent_response"),
            ("untimed-read", "ambiguous_stream_context"),
        ):
            (raw,) = self.rows(label)
            self.assertEqual((raw["address"], raw["pairing_reason"]), (None, reason))
            self.assertEqual(raw["reason"], "address_not_established")
            self.assertNotIn(raw["id"], self.plotted)
        markers = [r for r in self.by_id.values() if r["reason"] == "conflicting_capture_bytes"]
        self.assertEqual(len(markers), 1)
        self.assertEqual((markers[0]["kind"], markers[0]["raw_words"]), ("undecoded", []))
        self.assertIsNotNone(markers[0]["time"]["unix_ns"])

    def test_map_precedence_partial_fields_exact_time_and_version_split(self):
        self.assertEqual(self.model("expired")["reason"], "no_map_version")
        self.assertIn("local", self.model("expired")["matched_scope"])
        self.assertEqual(self.model("ambiguous")["reason"], "map_scope_ambiguous")
        self.assertEqual(self.model("untimed-write")["reason"], "map_time_unknown")
        self.assertEqual(self.model("permanent-write")["value"], "25")
        self.assertEqual(self.model("before_change")["version"], "1")
        self.assertEqual(self.model("after_change")["version"], "2")
        self.assertEqual(self.model("before_change")["response_unix_ns"], str(CHANGE - 1))
        self.assertEqual(self.model("after_change")["request_unix_ns"], str(CHANGE))
        cross = self.model("cross")
        self.assertEqual(
            (cross["reason"], cross["version"], cross["response_version"], cross["value"]),
            ("map_version_changed_within_transaction", "1", "2", None),
        )
        partial = {r["address"]: self.overlay[r["id"]] for r in self.rows("partial")}
        self.assertEqual(partial[101]["reason"], "model_field_not_fully_observed")
        self.assertEqual(partial[101]["raw_words"], [1])
        self.assertIsNone(partial[101]["value"])
        self.assertEqual((partial[102]["value"], partial[103]["value"]), ("233/5", "25"))
        self.assertTrue({partial[k]["row_id"] for k in (102, 103)} <= self.plotted)
        for row in self.by_id.values():
            time = row["time"]
            if time["raw"]:
                raw = time["raw"]
                self.assertEqual((raw["resolution_code"], raw["offset_seconds"]), (10, "0"))
                n, rem = divmod(int(raw["ticks"]), 10)
                self.assertEqual(time["unix_ns"], None if rem else str(n))
        unknown = set(self.report["unknown_time"])
        self.assertIn(self.rows("fine-write")[0]["id"], unknown)
        self.assertIn(self.rows("untimed-read")[0]["id"], unknown)
        self.assertTrue(unknown.isdisjoint(self.plotted))
        for model in self.overlay.values():
            self.assertIs(model["physical_effect_verified"], False)
            if model["reason"]:
                self.assertNotIn(model["row_id"], self.plotted)

    def test_simple_packet_block_direct_bundle_preserves_absence(self):
        # #8 refuses absent packet clocks. Its exact-time path above instead
        # carries non-integral nanoseconds. This control invokes #13 directly.
        out = self.ws.native(
            "pcap-bundle",
            "build",
            CAPTURES / (NAME + ".untimed.pcapng"),
            "--register-map",
            CAPTURES / (NAME + ".map.json"),
            "--capture-point",
            "local",
        )
        by_tid = {}
        for b in out["bundles"]:
            for f in b["fields"]:
                if f["name"] == "transaction_id":
                    by_tid[f["value"]] = b
        for label, reason in (
            ("untimed-read", "address_not_established"),
            ("untimed-write", "map_time_unknown"),
            ("permanent-write", None),
        ):
            tid = self.oracle["exchanges"][label]["tid"]
            b = by_tid[tid]
            self.assertEqual(b["pairing"]["reason"], "ambiguous_stream_context")
            self.assertEqual(b["interpretations"][0]["reason"], reason)

    def test_series_bins_and_quality_boundary_kinds(self):
        self.assertTrue(all(s["connectors"] == [] for s in self.report["series"]))
        pressures = {s["operation"]: s for s in self.report["series"] if s["address"] == 200}
        self.assertEqual(
            {k: len(s["points"]) for k, s in pressures.items()}, dict(read=10, candidate_read=2)
        )
        pressure = pressures["read"]
        self.assertEqual([b["count"] for b in pressure["bins"]], [4, 2, 4])
        for b in pressure["bins"]:
            extremes = [b[k] for k in ("first", "max", "min", "last")]
            self.assertEqual(set(extremes), set(b["rows"]))
            self.assertEqual((extremes[0], extremes[-1]), (b["rows"][0], b["rows"][-1]))
        # Two exchanges are missing in the middle of this connection. The replies after
        # them could belong to a missing request.
        for i in range(2):
            reported, change = self.rows("gap" + str(i))
            self.assertEqual(
                (reported["kind"], change["kind"]), ("value_reported", "change_observed")
            )
            self.assertIn(reported["id"], pressure["points"])
        for i in range(2, 4):
            (possible,) = self.rows("gap" + str(i))
            self.assertEqual(
                (possible["kind"], possible["reason"]), ("value_candidate", "reply_not_verified")
            )
            self.assertEqual(possible["pairing_reason"], "candidate_unverified_boundary")
            self.assertIn(possible["id"], pressures["candidate_read"]["points"])
        self.assertEqual({s["unit"] for s in self.report["series"]}, {"psi", "degC", "cycles"})
        self.assertEqual(
            {(s["version"], s["operation"]) for s in self.report["series"] if s["address"] == 100},
            {("1", "write"), ("1", "read"), ("2", "read")},
        )
        gap = next(r for r in self.views[self.name]["rows"] if r["metric"] == "stream.gap")
        kinds = ("informational", "pairing-limiting", "reconstruction-limiting")
        control = dict(rows=[dict(gap, kind=k, metric="coverage.boundary") for k in kinds])
        self.assertEqual(
            [b["breaks_series"] for b in timeline_series.bands(self.name, control, {}, [])],
            [False, True, True],
        )

    def test_values_that_are_not_verified_are_compared_only_with_each_other(self):
        """And only on request. What is verified stays the same."""
        report = self.build(candidates=True)
        self.assertTrue(report["request"]["candidates"])
        self.assertEqual(Validator(json.loads(SCHEMA.read_bytes())).errors(report), [])
        rows = {r["id"]: r for r in report["rows"]}
        extra = [r for r in rows.values() if r["id"] not in self.by_id]
        self.assertEqual({r["kind"] for r in extra}, {"change_candidate"})
        for r in extra:
            self.assertEqual(
                (r["association"], rows[r["previous"]]["kind"]), ("candidate", "value_candidate")
            )
        self.assertEqual(len(extra), 1)
        for r in self.report["rows"]:
            self.assertEqual(rows[r["id"]], r)
            if r["kind"] == "change_observed":
                self.assertEqual(rows[r["previous"]]["association"], "verified")
        self.assertEqual(report["wire"], self.report["wire"])
        with self.assertRaises(Problem):
            self.build(candidates="yes")

    def test_a_write_with_a_reply_that_may_not_be_its_own_is_never_confirmed(self):
        """The capture misses the start of the connection, so each reply could be a late one."""
        plant = Plant().connect("a")
        del plant.records[:]
        plant.at(1).write("a", 100, 7).at(2).read("a", 100, 7).at(3).read("a", 100, 8)
        plant.at(4).exchange("a", "060064000a", "8602").at(5).close("a")
        site = Site(
            self, {("x.pcap", "local"): plant}, model=register_map(register("setpoint", 100))
        )
        request = dict(snapshot=site.pin)

        def told(**options):
            report = site.call("timeline", dict(request, **options))
            kinds = [r["kind"] for r in report["rows"]]
            return report, kinds, [[e["status"] for e in h["events"]] for h in report["history"]]

        report, kinds, history = told()
        self.assertEqual(
            kinds,
            ["write_requested", "write_reply_candidate", "value_candidate", "value_candidate"]
            + ["write_requested", "write_reply_candidate"],
        )
        replies = [r["candidate_for"] for r in report["rows"] if "candidate_for" in r]
        self.assertEqual(replies, ["write_acknowledged", "write_rejected"])
        self.assertEqual({r["framing"] for r in report["rows"]}, {"candidate"})
        self.assertEqual(history, [["requested", "reply_candidate"]] * 2)
        report, kinds, history = told(candidates=True)
        self.assertEqual(kinds.count("change_candidate"), 1)
        self.assertNotIn("change_observed", kinds)
        self.assertEqual(history[0], ["requested", "reply_candidate", "candidate_read_back"])

    def test_a_write_that_may_not_be_one_hides_the_write_before_it(self):
        """Another connection writes 7 after the verified 5, and the capture misses its start."""
        plant = Plant()
        plant.at(1).connect("b", client="192.0.2.11")
        del plant.records[:]
        plant.connect("a").at(2).write("a", 100, 5)
        plant.at(3).write("b", 100, 7).at(4).read("a", 100, 7).at(5).write("a", 100, 8)
        plant.at(6).read("a", 100, 8).close("a").close("b")
        model = register_map(register("setpoint", 100))
        site = Site(self, {("x.pcap", "local"): plant}, model=model)
        report = site.call("timeline", dict(snapshot=site.pin))
        self.assertEqual(Validator(json.loads(SCHEMA.read_bytes())).errors(report), [])
        value = {r["id"]: r["raw_words"][0] for r in report["rows"] if r["raw_words"]}
        found = {value[h["write"]]: [e["status"] for e in h["events"]] for h in report["history"]}
        self.assertEqual(found[5], ["requested", "acknowledged"])
        self.assertEqual(found[7], ["requested", "reply_candidate"])
        self.assertEqual(found[8], ["requested", "acknowledged", "read_back"])
        drawn = {s["operation"]: [value[p] for p in s["points"]] for s in report["series"]}
        self.assertEqual(drawn, dict(write=[5, 8], candidate_write=[7], read=[7, 8]))

    def test_quality_band_stays_in_the_selected_vlan(self):
        # Use the same receipt and timestamps. Only the logical packet scope varies.
        views = deepcopy(self.views)
        view = views[self.name]
        gap = next(r for r in view["rows"] if r["metric"] == "stream.gap")
        scope = gap["packet_scope"]
        selected = dict(scope, vlans=[20])
        other = dict(scope, vlans=[10])
        view["rows"] = [dict(gap, packet_scope=scope) for scope in (selected, other)]
        scoped = timeline.build(
            self.snapshot, self.inputs, self.results, views, selector=dict(scope=selected)
        )
        self.assertEqual(scoped["inputs"][0]["view_sha256"], digest(view))
        self.assertEqual([band["scope"] for band in scoped["bands"]], [selected])
        self.assertEqual(scoped["bands"][0]["quality_row_sha256"], digest(view["rows"][0]))

    def test_generated_series_retains_every_observed_extreme_and_row_link(self):
        # 1003 distinct observations across five full bins and one short tail.
        # Adjacent exact rational values may round to the same floating point.
        point = self.rows("before0")[0]
        original = self.overlay[point["id"]]
        rows = []
        models = {}
        numerators = {}
        for n in range(1003):
            key = digest(["sample", n])
            rows.append(dict(point, id=key, time=dict(point["time"], unix_ns=str(n))))
            numerators[key] = (1 << 60) + (n * 43) % 211
            models[key] = dict(original, row_id=key, value=str(numerators[key]) + "/100")
        (curve,) = timeline_series.series(rows, models, 200, lambda _: None)
        self.assertEqual([b["count"] for b in curve["bins"]], [200] * 5 + [3])
        self.assertEqual([key for b in curve["bins"] for key in b["rows"]], list(numerators))
        for bucket in curve["bins"]:
            keys = bucket["rows"]
            self.assertEqual((bucket["first"], bucket["last"]), (keys[0], keys[-1]))
            self.assertEqual(bucket["min"], min(keys, key=numerators.get))
            self.assertEqual(bucket["max"], max(keys, key=numerators.get))

    def test_references_identity_and_exact_limits(self):
        bundles = {
            b["bundle_sha256"]: {r["sha256"] for r in b["references"]}
            for _, job in self.results
            for b in job["bundles"]
        }
        for row in self.by_id.values():
            refs = bundles[row["bundle_sha256"]]
            self.assertTrue(row["references"] and set(row["references"]) <= refs)
            if model := self.overlay.get(row["id"]):
                self.assertIn(model["reference"], refs)
        count = dict(
            rows=len(self.by_id),
            series=len(self.report["series"]),
            bins=sum(len(s["bins"]) for s in self.report["series"]),
        )
        self.assertEqual(self.build(limits=count), self.report)
        for k, n in count.items():
            with self.assertRaisesRegex(Problem, "timeline_limit") as exc:
                self.build(limits={k: n - 1})
            self.assertEqual(exc.exception.details["field"], k)
        for options in [
            dict(selector=dict(time_ns=[str(START), str(CHANGE)])),
            dict(filters=dict(functions=[6])),
            dict(bin_ns=200_000_000),
        ]:
            self.assertNotEqual(self.build(**options)["key"], self.report["key"])
        repeated = timeline.build(self.snapshot, self.inputs, reversed(self.results), self.views)
        self.assertEqual(canonical(repeated), canonical(self.report))
        altered = deepcopy(self.snapshot)
        altered["analysis"]["annotation_revision"] = "12"
        with self.assertRaisesRegex(Problem, "snapshot_mismatch"):
            timeline.build(altered, self.inputs, self.results, self.views)

    def test_schema_and_wire_invariance_under_two_map_versions(self):
        validator = Validator(json.loads(SCHEMA.read_bytes()))
        self.assertEqual(validator.errors(self.report), [])
        session = self.rows("prior")[0]["session"]
        samples = []
        for alternative in (False, True):
            with tempfile.TemporaryDirectory(dir=self.root) as folder:
                current = sample(
                    self.ws,
                    self.snapshot,
                    self.name,
                    self.inputs[self.name],
                    session,
                    Path(folder),
                    alternative,
                )
                self.assertEqual(validator.errors(current), [])
                samples.append(current)
        self.assertEqual(canonical(samples[0]) + b"\n", SAMPLE.read_bytes())
        self.assertEqual(
            digest(samples[1]), "54a697b7498f3f3a9a239097b8732c42320e44bbe8631d3104146c8ef3789e63"
        )
        self.assertEqual(canonical(samples[0]["wire"]), canonical(samples[1]["wire"]))
        self.assertNotEqual(samples[0]["interpretations"], samples[1]["interpretations"])
        self.assertNotEqual(samples[0]["key"], samples[1]["key"])
