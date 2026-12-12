"""Replay the same session across snapshot, cache and producer changes."""

import json
import shutil
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from unittest.mock import patch

from tools.desktop.investigation import replay
from tools.desktop.investigation.common import Native
from tools.desktop.workspace import Workspace
from tools.tests import ROOT
from tools.tests.native import binary


class ReplayEndToEnd(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.src = self.root / "sources"
        self.dest = self.root / "ws"
        for name in ("modbus", "dnp3"):
            shutil.copytree(ROOT / "fixtures/rotated" / name, self.src / name)
        self.ws = Workspace(self.dest, self.src, binary().parent)
        self.call = self.ws.call
        self.call("init", {})
        self.chain = dict(path="modbus/chain.json")
        self.expected = json.loads((self.src / "modbus/expected.json").read_bytes())["sessions"][
            "target"
        ]

    def select(self, *, gap=False, options=None):
        view = self.call("refresh", options or {})
        pin = view["snapshot"]
        session = self.expected["resume_identity" if gap else "identity"]
        page = self.call("query", dict(snapshot=pin))
        (row,) = [r for r in page["sessions"] if r["identity"] == session]
        return dict(snapshot=pin, link=row["link"])

    def run_job(self, selection):
        result = self.call("run-job", selection)
        self.assertEqual(result["state"], "complete", result)
        ref = dict(key=result["key"], snapshot=result["snapshot"])
        return ref, result

    def test_cached_budget_refusal_keeps_verified_result_and_recipe(self):
        self.call("import", self.chain)
        selection = self.select()
        ref, _ = self.run_job(selection)
        original = self.call("job-status", ref)
        denied = self.call(
            "run-job", dict(selection, limits=dict(max_bytes=1000, timeout_ms=30000))
        )
        self.assertEqual(denied["error"], "job_byte_budget")
        self.assertEqual(self.call("job-status", ref), original)
        self.assertEqual(self.call("open-job", ref)["state"], "complete")
        self.assertEqual(self.call("verify-job", ref)["reproduction"], "reproduced")

    def test_rotated_session_ends_on_last_packet(self):
        self.call("import", self.chain)
        pin = self.select()["snapshot"]
        timeline = self.call("timeline", dict(snapshot=pin))
        view = self.call("quality", dict(snapshot=pin))
        ends = [r for r in view["rows"] if r["reason"] == "unclosed_end" and r["session"]]
        sessions = json.loads((self.src / "modbus/expected.json").read_bytes())["sessions"]
        expected = {
            (sessions[name]["identity"], 2, frame)
            for name, frame in (("vlan", "4"), ("unrelated", "7"), ("reused", "14"))
        }
        for metric in ("boundary", "extent"):
            self.assertCountEqual(
                [
                    (r["session"], r["links"][0]["member"], r["links"][0]["frame"])
                    for r in ends
                    if r["metric"] == metric
                ],
                expected,
            )
        self.assertNotIn("not_replayed", {r["reason"] for r in timeline["bands"]})

    def test_cold_warm_hit_and_snapshot_independence(self):
        self.call("import", self.chain)
        first = self.select()
        ref, cold = self.run_job(first)
        self.assertFalse(cold["cache_hit"])
        self.call("import", dict(path="dnp3/chain.json"))
        ref2, warm = self.run_job(self.select())
        self.assertTrue(warm["cache_hit"])
        self.assertEqual(cold["manifest"], warm["manifest"])
        self.assertNotEqual(ref["snapshot"], ref2["snapshot"])
        self.assertEqual(ref["key"], ref2["key"])
        self.assertNotEqual(cold["envelope_sha256"], warm["envelope_sha256"])
        restored = Workspace(self.dest, self.src, binary().parent)
        for where in (ref, ref2):
            data = restored.call("verify-job", where)
            self.assertEqual(data["records"], "record_verified")
            self.assertEqual(data["digests"], "digests_consistent")
            self.assertEqual(data["reproduction"], "reproduced")

    def test_concurrent_requests_share_export(self):
        self.call("import", self.chain)
        target = self.select()
        entered = Event()
        go = Event()
        original = replay.drilldown.export

        def hold(*args, **kwargs):
            entered.set()
            if not go.wait(5):
                raise RuntimeError("timed out")
            return original(*args, **kwargs)

        with (
            patch.object(replay.drilldown, "export", side_effect=hold) as export,
            ThreadPoolExecutor(2) as pool,
        ):
            first = pool.submit(self.call, "run-job", target)
            self.assertTrue(entered.wait(5))
            second = pool.submit(self.call, "run-job", target)
            go.set()
            self.assertEqual(first.result(10)["manifest"], second.result(10)["manifest"])
            self.assertEqual(export.call_count, 1)

    def test_gap_before_and_after_repair(self):
        member = self.src / "modbus/1.pcap"
        raw = member.read_bytes()
        member.unlink()
        self.call("import", dict(self.chain, gaps=[1]))
        old, before = self.run_job(dict(self.select(gap=True), with_predecessors=True))
        self.assertTrue(any(b["reason"] == "chain_gap" for b in before["manifest"]["boundaries"]))
        member.write_bytes(raw)
        self.call("import", self.chain)
        new, _ = self.run_job(dict(self.select(), with_predecessors=True))
        self.assertNotEqual(old["key"], new["key"])
        for left, right, change in ((old, new, "newly_decoded"), (new, old, "no_longer_decoded")):
            diff = self.call("diff-jobs", dict(old=left, new=right))
            self.assertIn(change, {row["outcome"] for row in diff["rows"]})
            self.assertEqual(diff["old"]["snapshot"], left["snapshot"])

    def test_cached_corruption_without_the_original_binary(self):
        self.call("import", self.chain)
        selection = self.select()
        ref, result = self.run_job(selection)
        path = self.ws.replays.jobs.results / ref["key"] / "bundles.json"
        original = path.read_bytes()
        with (
            patch.dict(self.ws.native.paths, {"pcap-bundle": self.root / "missing"}),
            patch.object(Native, "__call__", side_effect=AssertionError("wrong executable")),
        ):
            unavailable = self.call("verify-job", ref)
            self.assertEqual(unavailable["records"], "record_verified")
            self.assertEqual(unavailable["reason"], "pinned_executable_missing")
            path.write_bytes(b"fault")
            lost = self.call("verify-job", ref)
            self.assertIn("cache_entry_corrupt", lost["issues"])
            self.assertEqual(lost["reason"], "pinned_executable_missing")
            self.assertFalse(path.exists())
        _, retry = self.run_job(selection)
        self.assertEqual(result["manifest_sha256"], retry["manifest_sha256"])
        self.assertEqual(path.read_bytes(), original)
        path.write_bytes(b"corrupt")
        reopened = self.call("open-job", ref)
        self.assertIn("cache_entry_corrupt", reopened["issues"])
        self.assertEqual(path.read_bytes(), original)

    def test_case_dependency_survives_until_release(self):
        self.call("import", self.chain)
        selection = self.select()
        ref, _ = self.run_job(selection)
        exported = self.call(
            "case-export",
            dict(
                snapshot=ref["snapshot"],
                selections=[dict(link=selection["link"], analysis_key=ref["key"])],
                include_raw_bytes=True,
            ),
        )
        check = dict(pin=exported["pin"], manifest_sha256=exported["manifest_sha256"])
        self.assertEqual(self.call("evict-job", ref)["outcome"], "retained_pinned_by_case")
        self.assertEqual(self.call("case-verify", check)["workspace"]["outcome"], "available")
        self.call("release", dict(pin=exported["pin"]))
        self.assertEqual(self.call("evict-job", ref)["outcome"], "evicted")
        after = self.call("case-verify", check)
        self.assertEqual(after["workspace"]["missing"][0]["key"], ref["key"])
        self.assertEqual(after["findings"][0]["reproduction"], "reproduced")

    def test_mapped_old_results_and_diff(self):
        self.call("import", self.chain)
        doc = json.loads((ROOT / "crates/bundle/tests/fixtures/fc23-map.json").read_bytes())
        where = self.src / "map.json"
        saved = []
        for version in ("1", "2"):
            doc["maps"][0]["version"] = version
            where.write_text(json.dumps(doc))
            selection = self.select(options=dict(register_map=where.name))
            ref, _ = self.run_job(selection)
            saved.append(ref)
            view = self.call("open", selection)
            self.assertTrue(view["bundles"][0]["interpretations"])
        self.assertNotEqual(saved[0]["key"], saved[1]["key"])
        diff = self.call("diff-jobs", dict(old=saved[0], new=saved[1]))
        self.assertIn("maps", diff["changed_inputs"])
        for ref in saved:
            self.assertEqual(self.call("verify-job", ref)["reproduction"], "reproduced")
