"""Exercise complete views, paging, revision diffs and scoped case attachments."""

import hashlib
import json
import shutil
import sqlite3
import tempfile
import unittest
import zipfile
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from tools.desktop.investigation import quality, quality_replay
from tools.desktop.investigation.common import Problem, canonical, digest
from tools.desktop.investigation.replay import Replay
from tools.desktop.workspace import Workspace
from tools.tests import ROOT
from tools.tests.captures import ACK, Plant, Site, open_all
from tools.tests.native import binary


class Quality(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.src = root / "input"
        self.src.mkdir()
        self.ws = Workspace(root / "ws", self.src, binary().parent)
        self.call = self.ws.call
        self.name = "modbus_transaction_search.pcap"

    def single(self):
        shutil.copyfile(ROOT / "fixtures/semantics" / self.name, self.src / self.name)
        self.call("import", dict(path=self.name, capture_point="local"))
        return self.call("refresh", {})["snapshot"]

    def test_header_and_replay_parts_are_independently_identified(self):
        pin = self.single()
        before = self.call("quality", dict(snapshot=pin))
        link = self.call("query", dict(snapshot=pin))["sessions"][0]["link"]
        self.assertEqual(before["replay"]["not_replayed"], 14)
        self.call("run-job", dict(snapshot=pin, link=link))
        after = self.call("quality", dict(snapshot=pin))
        self.assertEqual(after["replay"]["not_replayed"], 13)
        self.assertEqual(before["receipt"], after["receipt"])
        self.assertNotEqual(before["replay"]["key"], after["replay"]["key"])
        self.assertEqual(
            [r for r in before["rows"] if r["metric"] == "disposition"],
            [r for r in after["rows"] if r["metric"] == "disposition"],
        )
        scope = dict(snapshot=pin, session=link["session"])
        self.assertTrue(
            all(r["session"] == link["session"] for r in self.call("quality", scope)["rows"])
        )
        snap, datasets = self.ws.repo.open_snapshot(self.ws.repo.load(), pin)
        view = quality.build(self.ws, snap, datasets[link["input"]])
        self.assertEqual(digest(view), after["view_sha256"])
        cursor = None
        seen = []
        while True:
            selection = dict(snapshot=pin, page_size=11)
            if cursor:
                selection["cursor"] = cursor
            page = self.call("quality", selection)
            self.assertLessEqual(len(page["rows"]), 11)
            seen.extend(page["rows"])
            cursor = page["next_cursor"]
            if not cursor:
                break
        self.assertEqual(seen, view["rows"])
        links = sum(len(r["links"]) for r in after["rows"])
        self.assertEqual(after, self.call("quality", dict(snapshot=pin, limits={"links": links})))
        shorter = self.call("quality", dict(snapshot=pin, limits={"links": links - 1}))
        self.assertIsNotNone(shorter["next_cursor"])
        self.assertLessEqual(sum(len(r["links"]) for r in shorter["rows"]), links - 1)
        with self.assertRaises(Problem) as failure:
            self.call("quality", dict(snapshot=pin, limits={"links": 0}, session=link["session"]))
        self.assertEqual(failure.exception.details["field"], "links")
        with self.assertRaises(Problem):
            self.call("quality", dict(snapshot=pin, page_size=201))

    def test_dense_witnesses_page_without_cutting_counts_or_crossing_views(self):
        pin = self.single()
        query = dict(snapshot=pin, limits={"links": 50})
        view = self.call("quality", query)
        row = next(
            r for r in view["rows"] if r["metric"] == "disposition" and r["scope"] == "member"
        )
        self.assertEqual(row["link_count"], 111)
        self.assertEqual(row["count"], 111)
        self.assertEqual(len(row["links"]), 4)
        links = row["links"].copy()
        while len(links) < row["count"]:
            page = dict(view_sha256=view["view_sha256"], row=row["link_row"], offset=len(links))
            more = self.call("quality", dict(query, link_page=page))["rows"][0]
            self.assertLessEqual(len(more["links"]), 50)
            self.assertEqual(more["link_offset"], len(links))
            self.assertEqual(more["row_sha256"], digest(row))
            links.extend(more["links"])
        self.assertEqual([int(link["frame"]) for link in links], list(range(1, 112)))
        self.assertEqual(
            row["links_sha256"], hashlib.sha256(b"".join(map(canonical, links))).hexdigest()
        )
        with self.assertRaisesRegex(Problem, "invalid_request"):
            self.call("quality", dict(query, link_page=page, session=links[0]["session"]))
        with self.assertRaisesRegex(Problem, "quality_view_changed"):
            self.call("quality", dict(query, link_page=dict(page, view_sha256="0" * 64)))

    def test_scoped_findings_survive_cache_eviction(self):
        pin = self.single()
        result = self.call(
            "search-transactions", dict(snapshot=pin, mode="complete", where={"vlan": 20})
        )
        open_all(self.call, result)
        self.assertTrue(result["rows"])
        (view,) = result["quality"]
        self.assertTrue(view["rows"])
        self.assertTrue(all(r["packet_scope"]["vlans"] == [20] for r in view["rows"]))
        self.assertNotIn("missing_capture_bytes", json.dumps(view))
        hit = result["rows"][0]
        link = next(
            r["link"]
            for r in self.call("query", dict(snapshot=pin))["sessions"]
            if r["identity"] == hit["session"]
        )
        rows = self.call("quality", dict(snapshot=pin, session=link["session"]))["rows"]
        picked = rows[0]
        ref = dict(view_sha256=view["view_sha256"], rows=[digest(picked)])
        case = self.call(
            "case-export",
            dict(snapshot=pin, include_raw_bytes=True, selections=[dict(link=link, quality=ref)]),
        )
        with zipfile.ZipFile(self.ws.repo.path.parent / case["file"]) as z:
            docs = [json.loads(z.read(n)) for n in z.namelist() if "/attachments/" in n]
        (citation,) = docs
        self.assertEqual(citation["view_sha256"], view["view_sha256"])
        self.assertEqual(citation["rows"], [picked])
        self.assertEqual(
            self.call("evict-job", dict(key=hit["analysis_key"]))["outcome"], "evicted"
        )
        self.assertEqual(
            self.call(
                "case-verify", dict(pin=case["pin"], manifest_sha256=case["manifest_sha256"])
            )["workspace"]["outcome"],
            "available",
        )
        again = self.call(
            "case-export",
            dict(snapshot=pin, include_raw_bytes=True, selections=[dict(link=link, quality=ref)]),
        )
        self.assertEqual(again["manifest_sha256"], case["manifest_sha256"])

    def test_a_view_needs_no_result_that_a_search_has_read(self):
        pin = self.single()
        query = dict(snapshot=pin, mode="complete", page_size=5)
        found = open_all(self.call, self.call("search-transactions", query))
        keys = [row["analysis_key"] for row in found["sessions"]]
        self.assertGreater(len(keys), 1)
        view = self.call("quality", dict(snapshot=pin))
        streams = self.call("quality", dict(snapshot=pin, active_flows=1))
        graph = self.call("topology", dict(snapshot=pin))
        path = self.ws.repo.path / "search.v1"
        kept = path.read_bytes()

        def quality():
            return self.call("quality", dict(snapshot=pin))

        with patch.object(Replay, "read_verified", side_effect=AssertionError("result was read")):
            self.assertEqual(quality(), view)
            self.assertEqual(self.call("search-transactions", query), found)
        # The view is the same if it has to read the results.
        path.unlink()
        self.assertEqual(quality(), view)

        def renewed(count):
            self.assertEqual(quality(), view)
            (row,) = self.call("status", {})["made_again"]
            self.assertEqual((row["what"], row["count"], row["state"]), ("rows", count, "intact"))

        # With a damaged file nobody can tell what was decoded. The results do.
        with closing(sqlite3.connect(path)) as db:
            db.execute("CREATE TABLE manifests(view_id TEXT PRIMARY KEY, document BLOB)")
        renewed(1)
        path.write_bytes(b"not a database, and long enough to be read as one" * 200)
        renewed(2)
        path.write_bytes(kept)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE findings SET document=x'00'")
        renewed(3)
        path.write_bytes(kept)
        self.call("evict-job", dict(key=keys[0]))
        self.assertEqual(quality(), view)
        self.assertEqual(self.call("search-transactions", query)["quality"], found["quality"])
        # What needs the packets writes them again.
        self.assertEqual(self.call("quality", dict(snapshot=pin, active_flows=1)), streams)
        # The topology still knows the protocol, the units and the rows.
        self.assertEqual(self.call("topology", dict(snapshot=pin))["quality"], graph["quality"])
        path.unlink()
        self.assertNotEqual(quality()["view_sha256"], view["view_sha256"])

    def test_the_stream_of_a_busy_connection(self):
        """More polls and packets in one window than there would be room for messages."""
        polls = Plant().connect("a")
        for n in range(300):
            polls.read("a", 100, n)
        for n in range(4200):
            polls.send("a", n % 2, flags=ACK)
        site = Site(self, {("x.pcap", "local"): polls.close("a")})
        site.search()
        request = dict(snapshot=site.pin, active_flows=1)
        # The largest stream has 4 KB for each of 16,384 packets and of one window more.
        budget = site.workspace.budget
        for peak, options in ((144 << 20, dict(active_flows=1)), (64 << 20, {})):
            asked = dict(snapshot=site.pin, **options)
            with patch.object(budget, "reserve", wraps=budget.reserve) as reserve:
                view = site.call("quality", asked)
            self.assertEqual(reserve.call_args.args[1], peak)
        run, sizes = quality_replay.process.run, []

        def measured(argv, *args, **options):
            result = run(argv, *args, **options)
            with open(result["stdout"], "rb") as log:
                lines = [len(line) for line in log]
            longest = int(argv[argv.index("--event-bytes") + 1])
            sizes.append((max(lines) / longest, sum(lines) / options["max_log_bytes"]))
            return result

        with patch.object(quality_replay.process, "run", measured):
            view = site.call("quality", request)
        # Neither limit is near.
        self.assertEqual(len(sizes), 1)
        self.assertLess(max(sizes[0]), 0.5)
        found = [row for row in view["rows"] if row.get("source") == "physical_export_stream"]
        self.assertEqual(
            [(row["reason"], row["links"][0]["frame"]) for row in found],
            [("reconstruction_window_budget", "4096"), ("eof", "4806")],
        )

    def test_diff_ignores_link_position_and_bounds_the_combined_document(self):
        pin = self.single()
        ref = dict(snapshot=pin)
        request = dict(old=ref, new=ref)
        entry = dict(epoch="one", capture_point="local")
        row = dict(reason="assigned", link_row=0, link_count=5)
        old = dict(entry=entry, rows=[row])
        added = dict(reason="earlier")
        new = dict(entry=entry, rows=[added, dict(row, link_row=1)])
        with patch.object(quality, "build", side_effect=[old, new]):
            diff = self.call("quality-diff", request)
        self.assertEqual(diff["removed"], [])
        self.assertEqual(diff["added"], [added])
        with (
            patch.object(quality, "build", side_effect=[old, new]),
            patch.object(quality, "MAX_DOC", len(canonical(diff)) - 1),
            self.assertRaises(Problem) as failure,
        ):
            self.call("quality-diff", request)
        self.assertEqual(failure.exception.details["field"], "document_bytes")

    def test_two_epochs_and_late_member_diff(self):
        root = ROOT / "fixtures/rotated"
        for folder in ("modbus", "dnp3"):
            shutil.copytree(root / folder, self.src / folder)
            self.call("import", dict(path=f"{folder}/chain.json"))
        pin = self.call("refresh", {})["snapshot"]
        result = self.call("search-transactions", dict(snapshot=pin))
        self.assertEqual(len({v["view_sha256"] for v in result["quality"]}), 2)
        for n in ("chain.json", "1.pcap", "3.pcap"):
            shutil.copyfile(root / "boundary" / n, self.src / n)
        self.call("import", dict(path="chain.json", gaps=[2]))
        current = self.call("refresh", {})["snapshot"]
        rows = self.call("query", dict(snapshot=current))["sessions"]
        old_inputs = {v["input"] for v in result["quality"]}
        name = next(r["input"] for r in rows if r["input"] not in old_inputs)
        old = dict(snapshot=current, input=name)
        before = self.call("quality", old)
        shutil.copyfile(root / "boundary/2.pcap", self.src / "2.pcap")
        self.call("import", dict(path="chain.json"))
        new = dict(snapshot=self.call("refresh", {})["snapshot"], input=name)
        self.assertEqual(canonical(before), canonical(self.call("quality", old)))
        diff = self.call("quality-diff", dict(old=old, new=new))
        self.assertIn("chain_gap", [r["reason"] for r in diff["removed"]])
        self.assertNotIn("chain_gap", [r["reason"] for r in diff["added"]])

    def test_view_schema_and_sample(self):
        from tools.schemas import Validator

        spec = Path(__file__).resolve().parents[2] / "docs/schemas/quality-view.v1.schema.json"
        sample = Path(__file__).parent / "fixtures/schema_samples/quality-view.v1.json"
        validator = Validator(json.loads(spec.read_bytes()))
        doc = json.loads(sample.read_bytes())
        self.assertEqual(validator.errors(doc), [])
        self.assertEqual(
            (doc["receipt"]["pass_cost"]["bytes_read"], doc["receipt"]["totals"]["packets"]),
            (116, 7),
        )
        pin = self.single()
        self.call("search-transactions", dict(snapshot=pin, mode="complete"))
        checked = self.call("quality", dict(snapshot=pin))
        self.assertEqual(validator.errors(checked), [])
        for row in checked["rows"]:
            if row["quantity"] == "extent_unknown":
                self.assertNotIn("length", row)
            if row["metric"] != "disposition":
                self.assertFalse(row["additive"])

    def test_search_reports_quality_under_a_separate_version(self):
        from tools.schemas import Validator

        spec = Path(__file__).resolve().parents[2] / "docs/schemas/search-result.v4.schema.json"
        sample = Path(__file__).parent / "fixtures/schema_samples/search-result.v4.json"
        validator = Validator(json.loads(spec.read_bytes()))
        doc = json.loads(sample.read_bytes())
        self.assertEqual(validator.errors(doc), [])
        pin = self.single()
        r = self.call("search-transactions", dict(snapshot=pin, mode="complete"))
        self.assertEqual(validator.errors(r), [])
        self.assertEqual(
            r["quality"][0]["view_sha256"], self.call("quality", dict(snapshot=pin))["view_sha256"]
        )
        v1 = self.call("search-transactions", dict(snapshot=pin, include_quality=False))
        self.assertEqual(v1["schema"], "pcap-evidence.search-result.v3")
        self.assertNotIn("quality", v1)
