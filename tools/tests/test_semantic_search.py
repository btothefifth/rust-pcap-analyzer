"""End-to-end checks from committed session candidates to evidence references."""

import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.desktop.investigation import drilldown
from tools.desktop.investigation import semantic_search as search
from tools.desktop.investigation.common import Problem, canonical, digest, read
from tools.desktop.workspace import Workspace
from tools.tests import ROOT
from tools.tests.captures import Plant, Site, open_all
from tools.tests.native import binary

FIXTURES = ROOT / "fixtures/semantics"
BOUNDARY = ROOT / "fixtures/rotated/boundary"


class SemanticSearch(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.sources = self.root / "src"
        self.sources.mkdir()
        self.ws = Workspace(self.root / "ws", self.sources, binary().parent)
        self.call = self.ws.call
        self.oracle = read(FIXTURES / "modbus_transaction_search.expected.json")
        self.pin = self.add(self.oracle["capture"])
        self.where = self.oracle["query"]
        self.selector = dict(time_ns=self.oracle["gap_free_time_ns"])
        self.store = self.ws.repo.path / "search.v1"

    def add(self, name):
        shutil.copyfile(FIXTURES / name, self.sources / name)
        self.call("import", dict(path=name, capture_point="local"))
        return self.call("refresh", {})["snapshot"]

    def query(self, mode="available", **request):
        return self.call(
            "search-transactions", dict({"snapshot": self.pin, "mode": mode}, **request)
        )

    def decoded(self, **request):
        """A search whose results were all opened, so that they are there and not only the rows."""
        return open_all(self.call, self.query("complete", **request))

    def forget(self, key):
        """A result can be evicted and the projection file deleted at any time."""
        self.call("evict-job", dict(key=key))
        self.store.unlink()

    def test_scoped_writes_unknown_read_and_byte_witnesses(self):
        r = self.query("complete", where=self.where)
        self.assertEqual(r["coverage"], "incomplete")
        # The third session uses a port which does not identify its server.
        self.assertEqual(r["counts"]["evaluated_with_undecoded_regions"], 3)
        self.assertEqual(r["counts"]["evaluated"], len(self.oracle["sessions"]))
        reasons = {"missing_capture_bytes", "conflicting_capture_bytes", "message_role_unknown"}
        self.assertTrue(reasons <= set(r["reasons"]))
        hits = []
        for row in r["rows"]:
            result = self.call("open-job", dict(snapshot=self.pin, key=row["analysis_key"]))
            self.assertIn(row["value_reference"], json.dumps(result["bundles"]))
            first = int(result["export"]["packets"][0]["origin"]["frame"])
            hits.append(
                dict(session=self.oracle["packets"][first - 1]["session"], ordinal=row["ordinal"])
            )
        self.assertCountEqual(hits, self.oracle["matches"])
        reads = self.query(where=dict(operation="read", address=100))
        self.assertEqual(reads["counts"]["unknown_predicate"], 1)
        self.assertTrue(
            all(r["operation"] == "read" and r["address"] == 100 for r in reads["rows"])
        )
        self.assertTrue(self.query(selector=dict(port=502))["narrowed_by_port_rule"])
        self.assertLess(
            self.query(selector=dict(port=502))["counts"]["candidates"],
            len(self.oracle["sessions"]),
        )

    def test_cursor_tracks_forgotten_sessions_even_with_identical_counts(self):
        options = dict(selector=self.selector)
        full = self.decoded(**options)
        a, b = [r["analysis_key"] for r in full["sessions"] if r["matched"] == 2]
        for include in (True, False):
            self.forget(a)
            first = self.query(page_size=4, include_quality=include, **options)
            self.decoded(**options)
            self.forget(b)
            other = self.query(include_quality=include, **options)
            self.assertEqual(first["counts"], other["counts"])
            with self.assertRaisesRegex(Problem, "cursor_projection_changed"):
                self.query(cursor=first["next_cursor"], include_quality=include, **options)
            self.decoded(**options)

    def test_query_budget_is_not_a_permanent_job_limit(self):
        failing = Problem("limit_exceeded", "session", "reduce_input")
        with patch.object(drilldown, "export", side_effect=failing):
            result = self.query("complete", selector=self.selector, limits=dict(time_ms=15000))
        self.assertEqual(result["counts"]["unavailable"], 5)
        for session in result["sessions"]:
            job = self.ws.replays.jobs.envelope(session["analysis_key"], self.pin)
            self.assertEqual(job["limits"], dict(max_bytes=128 << 20, timeout_ms=30000))

    def test_projection_pages_rebuild_and_cursor_guards(self):
        selector = self.selector
        result = self.query("complete", selector=selector, limits=dict(replay_jobs=2))
        self.assertEqual(result["exhausted"], ["replay_jobs"])
        partial = self.query(selector=selector, page_size=1)
        self.assertEqual((partial["counts"]["evaluated"], partial["counts"]["pending"]), (2, 3))
        more = self.query("complete", selector=selector, limits=dict(replay_jobs=1))
        self.assertEqual(more["counts"]["pending"], 2)
        with self.assertRaises(Problem) as error:
            self.query(selector=selector, cursor=partial["next_cursor"])
        self.assertEqual(error.exception.code, "cursor_projection_changed")
        self.assertEqual(self.decoded(selector=selector)["coverage"], "complete")
        whole = self.query(selector=selector)
        page = self.query(selector=selector, page_size=2)
        self.store.unlink()
        self.assertEqual(whole, self.query(selector=selector))
        rows = page["rows"].copy()
        while page["next_cursor"] is not None:
            page = self.query(selector=selector, page_size=2, cursor=page["next_cursor"])
            rows += page["rows"]
        self.assertEqual(rows, whole["rows"])
        newer = self.add("modbus_fc23_split.pcap")
        with self.assertRaises(Problem) as error:
            self.query(snapshot=newer, selector=selector, cursor=partial["next_cursor"])
        self.assertEqual(error.exception.code, "snapshot_mismatch")
        self.assertEqual(self.query()["counts"]["candidates"], 14)
        self.assertEqual(self.query(snapshot=newer)["counts"]["candidates"], 15)

    def test_admission_is_inclusive_and_cancel_rolls_back(self):
        with patch.object(
            search.Filter, "hits", side_effect=lambda *args: (self.ws.native.flag.set() or [], 0)
        ):
            with self.assertRaises(Problem):
                self.query("complete", selector=self.selector)
        self.ws.native.flag.clear()
        snapshot, _ = self.ws.repo.open_snapshot(self.ws.repo.load(), self.pin)
        with search.transaction_store.Store(
            self.ws.repo.path, snapshot, search.OPTIONS
        ).batch() as tx:
            self.assertFalse(any(item["results"] for item in tx.manifest()["inputs"]))
        full = self.query("complete", selector=self.selector)
        for field, limit in [("candidates", 5), ("rows", len(full["rows"]))]:
            self.assertEqual(
                self.query(selector=self.selector, limits={field: limit})["coverage"], "complete"
            )
            self.assertEqual(
                self.query(selector=self.selector, limits={field: limit - 1})["exhausted"], [field]
            )
        for order in ("session", "time", "latest"):
            everything = self.query(selector=self.selector, order=order)["rows"]
            for limit in range(1, len(everything)):
                some = self.query(selector=self.selector, order=order, limits=dict(rows=limit))
                self.assertEqual(some["rows"], everything[:limit])
        for elapsed, expected in [(1_000_000, "complete"), (1_000_001, "incomplete")]:
            ticks = iter([0])
            with patch.object(
                search.time,
                "monotonic_ns",
                side_effect=lambda ticks=ticks, elapsed=elapsed: next(ticks, elapsed),
            ):
                result = self.query(selector=self.selector, limits={"time_ms": 1})
                self.assertEqual(result["coverage"], expected)

    def test_a_newer_snapshot_reuses_results_without_new_files(self):
        found = self.query("complete", selector=self.selector)
        chosen = dict(selector=dict(sessions=[s["session"] for s in found["sessions"]]))
        full = self.decoded(**chosen)
        jobs = self.ws.repo.path / "replay-jobs"
        files = sorted(jobs.rglob("*"))
        newer = self.add("modbus_fc23_split.pcap")
        for index in ("kept", "lost"):
            again = self.query("complete", snapshot=newer, **chosen)
            self.assertEqual(again["rows"], full["rows"], index)
            self.assertEqual(sorted(jobs.rglob("*")), files, index)
            self.store.unlink()
        key = full["rows"][0]["analysis_key"]
        # The result opens under each snapshot that holds its capture.
        for pin in (newer, self.pin):
            opened = self.call("open-job", dict(snapshot=pin, key=key))
            self.assertEqual((opened["state"], opened["snapshot"]), ("complete", pin))
        other = self.query("complete", snapshot=newer)["rows"]
        added = {row["analysis_key"] for row in other} - {
            row["analysis_key"] for row in self.query("complete")["rows"]
        }
        self.assertTrue(added)
        with self.assertRaisesRegex(Problem, "snapshot_mismatch"):
            self.call("open-job", dict(snapshot=self.pin, key=added.pop()))

    def test_a_full_index_takes_no_result_that_is_there_already(self):
        full = self.decoded(selector=self.selector)
        self.store.unlink()
        for mode in ("available", "complete"):
            with patch.object(search.transaction_store._Batch, "full", return_value=True):
                result = self.query(mode, selector=self.selector)
            self.assertEqual((result["exhausted"], result["rows"]), (["projection_bytes"], []))
        self.assertEqual(self.query(selector=self.selector)["rows"], full["rows"])

    def test_builder_and_profile_are_pinned(self):
        selection = dict(selector=self.selector)
        old = self.query("complete", **selection)
        shutil.copyfile(
            ROOT / "crates/bundle/tests/fixtures/fc23-map.json", self.sources / "map.json"
        )
        mapped = self.call("refresh", {"register_map": "map.json"})["snapshot"]
        stale = self.query(snapshot=mapped, **selection)
        self.assertEqual(stale["counts"]["stale_excluded"], 5)
        self.assertFalse(stale["rows"])
        self.store.unlink()
        self.assertEqual(old, self.query("complete", **selection))

    def test_unknown_times_survive_selection(self):
        snapshot, inputs = self.ws.repo.open_snapshot(self.ws.repo.load(), self.pin)
        data = next(iter(inputs.values()))
        rows = search.sessions(data)
        for row in rows.values():
            row["packets_without_timestamp"] = "1"
        with patch.object(search, "sessions", return_value=rows):
            result = self.query(selector={"time_ns": ["1", "2"]})
        self.assertEqual(result["counts"]["pending"], 14)
        self.assertEqual(result["counts"]["time_unknown"], 14)
        self.assertEqual(digest(snapshot), result["snapshot"])

    def test_a_case_survives_a_discarded_projection(self):
        full = self.query("complete", where=self.where)
        hit = next(r for r in full["rows"] if r["source_function"] == 6)
        key = hit["analysis_key"]
        self.store.unlink()
        again = self.query("complete", selector=dict(sessions=[hit["session"]]))
        self.assertEqual(again["rows"], [hit])
        link = next(
            r["link"]
            for r in self.call("query", dict(snapshot=self.pin))["sessions"]
            if r["identity"] == hit["session"]
        )
        case = self.call(
            "case-export",
            dict(
                snapshot=self.pin,
                include_raw_bytes=True,
                selections=[dict(link=link, analysis_key=key)],
            ),
        )

        def files():
            return {
                p.relative_to(self.ws.repo.path): hashlib.sha256(p.read_bytes()).hexdigest()
                for p in self.ws.repo.path.rglob("*")
                if p.is_file() and p != self.store
            }

        before = files()
        self.store.unlink()
        self.assertEqual(before, files())
        proof = self.call(
            "case-verify", dict(pin=case["pin"], manifest_sha256=case["manifest_sha256"])
        )
        self.assertEqual(proof["workspace"]["outcome"], "available")
        self.assertEqual(
            self.call("evict-job", dict(key=key))["outcome"], "retained_pinned_by_case"
        )

    def test_chain_map_filter_and_wire_values(self):
        service = Workspace(self.root / "rotated", ROOT, binary().parent)
        service.call("import", dict(path="fixtures/rotated/modbus/chain.json"))
        before = service.call("refresh", {})["snapshot"]
        after = service.call(
            "refresh", dict(register_map="crates/bundle/tests/fixtures/fc23-map.json")
        )["snapshot"]
        old = service.call(
            "search-transactions", dict(snapshot=before, mode="complete", where=dict(address=43981))
        )
        mapped = service.call(
            "search-transactions",
            dict(snapshot=after, mode="complete", where=dict(map_name="pump_speed")),
        )
        self.assertEqual(mapped["maps"][0]["row_id"], mapped["rows"][0]["id"])
        for field in (
            "address",
            "ordinal",
            "value",
            "scope",
            "frame",
            "member",
            "request_time_ns",
            "response_time_ns",
        ):
            self.assertEqual(old["rows"][0][field], mapped["rows"][0][field])
        self.assertEqual(mapped["rows"][0]["value"], 4660)

    def test_a_missing_chain_member_leaves_every_answer_incomplete(self):
        for name in ("chain.json", "1.pcap", "3.pcap"):
            shutil.copyfile(BOUNDARY / name, self.sources / name)
        ws = Workspace(self.root / "chain", self.sources, binary().parent)
        name = ws.call("import", dict(path="chain.json", gaps=[2]))["input"]
        pin = ws.call("refresh", {})["snapshot"]
        result = ws.call("search-transactions", dict(snapshot=pin, mode="complete"))
        (gap,) = result["missing_members"]
        self.assertEqual((gap["input"], gap["member"], gap["in_time"]), (name, 2, True))
        self.assertEqual(result["coverage"], "incomplete")
        self.assertIn("chain_member_missing", result["reasons"])
        # A port which matches no session still cannot claim absence.
        empty = dict(snapshot=pin, mode="complete", selector=dict(port=1))
        result = ws.call("search-transactions", empty)
        self.assertEqual((result["sessions"], result["coverage"]), ([], "incomplete"))
        # Connections after the missing file keep the scope they have in the capture.
        everything = dict(snapshot=pin, mode="complete", relation="exchanges")
        rows = ws.call("search-transactions", everything)["rows"]
        (data,) = ws.repo.open_snapshot(ws.repo.load(), pin)[1].values()
        (scope,) = {
            canonical(row["scope"]): row["scope"] for row in search.sessions(data).values()
        }.values()
        self.assertEqual((len(rows), {row["epoch"] for row in rows}), (2, {data["entry"]["epoch"]}))
        named = ws.call("search-transactions", dict(everything, where=dict(scope=scope)))
        self.assertEqual(named["rows"], rows)
        chart = ws.call("timeline", dict(snapshot=pin, selector=dict(scope=scope)))
        self.assertEqual(
            {row["session"] for row in chart["rows"]}, {row["session"] for row in rows}
        )

    def test_a_busy_connection_is_searched_whole_or_reported_as_too_large(self):
        plant = Plant().connect("poll")
        for n in range(120):
            plant.read("poll", 100, 2000 + n)
        captures = {("poll.pcap", "local"): plant.close("poll")}
        result = Site(self, captures).search(where=dict(value_ge=2000), page_size=200)
        self.assertEqual(result["coverage"], "complete")
        self.assertEqual([row["value"] for row in result["rows"]], list(range(2000, 2120)))
        self.assertEqual({row["address"] for row in result["rows"]}, {100})
        with patch.object(search.job_key, "MAX_RESULT", 1 << 20):
            result = Site(self, captures).search()
        self.assertEqual((result["coverage"], result["rows"]), ("incomplete", []))
        self.assertEqual([s["reason"] for s in result["sessions"]], ["replay_limit"])

    def test_another_protocols_port_does_not_hide_a_connection(self):
        """Port 20000 is configured for DNP3 and 5020 for nothing."""
        for service, coverage, reasons in (
            (502, "complete", []),
            (5020, "incomplete", ["protocol_ambiguous"]),
        ):
            plant = Plant().connect("poll", port=20000, service=service).read("poll", 100, 7)
            found = Site(self, {("poll.pcap", "local"): plant}).search()
            with self.subTest(service=service):
                self.assertEqual(found["coverage"], coverage)
                self.assertEqual(found["sessions"][0]["undecoded"], reasons)
                self.assertEqual([r["value"] for r in found["rows"]], [] if reasons else [7])

    def test_result_contract(self):
        from tools.schemas import Validator

        validator = Validator(read(ROOT / "docs/schemas/search-result.v3.schema.json"))
        example = ROOT / "tools/tests/fixtures/schema_samples/search-result.v3.json"
        for result in [
            self.query(include_quality=False),
            self.query("complete", page_size=2, include_quality=False),
            read(example),
        ]:
            self.assertEqual(validator.errors(result), [])
        self.assertEqual(search.predicate.summary(result["sessions"])["counts"], result["counts"])
        small = dict(page_size=1, include_quality=False)
        full = self.query(**small)
        size = sum(len(canonical(record)) for record in full["sessions"])
        with patch.object(search, "MAX_DOC", size - 1):
            with self.assertRaises(Problem) as error:
                self.query(**small)
            short = self.query(**small, include_sessions=False)
        error = error.exception
        self.assertEqual((error.code, error.artifact), ("view_limit", "coverage"))
        self.assertEqual(short, dict(full, sessions=None))
        self.assertEqual(validator.errors(short), [])
        self.assertEqual(result["rows"][0]["analysis_key"], result["sessions"][0]["analysis_key"])
