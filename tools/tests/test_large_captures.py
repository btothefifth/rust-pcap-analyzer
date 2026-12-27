"""What the workspace does with captures near and above its limits."""

import shutil
import unittest
from collections import Counter
from unittest.mock import patch

from tools.desktop import workspace
from tools.desktop.investigation import (
    case_operations,
    ingest,
    quality,
    quality_headers,
    transaction_store,
)
from tools.desktop.investigation.common import (
    MAX_BYTES,
    MAX_DOC,
    MAX_SOURCE,
    RESULT_PEAK,
    Problem,
    canonical,
    digest,
    read,
)
from tools.desktop.storage import census
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.captures import Plant, Site
from tools.tests.test_question import ask, site

MIB = 1 << 20


def plant(connections=3, polls=5):
    built = Plant()
    for n in range(connections):
        built.at(60 * n).connect(str(n))
        for k in range(polls):
            built.at(60 * n + 1 + k).read(str(n), 100, 1000 + k)
    return built


def code(test, call, *args, **kwargs):
    with test.assertRaises(Problem) as caught:
        call(*args, **kwargs)
    return caught.exception.as_dict()


class Import(unittest.TestCase):
    def test_a_large_capture_reserves_room_for_its_copy_and_index(self):
        found = Site(self, {})
        path = found.sources / "x.pcap"
        path.write_bytes(plant(polls=1000).pcap())
        size = path.stat().st_size
        request = dict(path="x.pcap", capture_point="a")
        budget = found.workspace.budget
        with patch.object(workspace, "IMPORT_PEAK", 0):
            used = census(budget.root).bytes
            budget.limit = used + 3 * size - 1
            self.assertEqual(
                code(self, found.call, "import", request)["error"], "workspace_disk_budget"
            )
            budget.limit = 512 * MIB
            with patch.object(budget, "reserve", wraps=budget.reserve) as reserve:
                found.call("import", request)
            self.assertEqual(reserve.call_args.args[1], 3 * size)
            # What it leaves behind is within the reservation.
            self.assertLess(census(budget.root).bytes - used, 3 * size)

    def test_a_capture_with_too_many_connections_is_refused(self):
        found = Site(self, {})
        (found.sources / "x.pcap").write_bytes(plant().pcap())
        request = dict(path="x.pcap", capture_point="a")
        with patch.object(ingest, "MAX_SESSIONS", 2):
            error = code(self, found.call, "import", request)
        self.assertEqual((error["error"], error["limit"]), ("import_sessions", 2))
        self.assertEqual(found.call("status", {})["inputs"], [])
        with patch.object(ingest, "MAX_SESSIONS", 3):
            self.assertTrue(found.call("import", request)["changed"])

    def test_a_rotation_counts_a_connection_once_in_each_file(self):
        found = Site(self, {})
        for path in (ROOT / "fixtures/rotated/boundary").iterdir():
            shutil.copyfile(path, found.sources / path.name)
        for option in ("--documents", "--max-sessions"):
            flags = [*ingest.SEARCH_FLAGS]
            flags[flags.index(option) + 1] = "1"
            with patch.object(ingest, "SEARCH_FLAGS", tuple(flags)), self.subTest(option):
                error = code(self, found.call, "import", dict(path="chain.json"))
                self.assertEqual(error["error"], "import_sessions")
        self.assertTrue(found.call("import", dict(path="chain.json"))["changed"])

    def test_many_small_connections_get_the_space_they_need(self):
        found = Site(self, {})
        path = found.sources / "x.pcap"
        path.write_bytes(plant(connections=500, polls=0).pcap())
        budget = found.workspace.budget
        with (
            patch.object(workspace, "IMPORT_PEAK", 0),
            patch.object(budget, "reserve", wraps=budget.reserve) as reserve,
        ):
            self.assertTrue(found.call("import", dict(path="x.pcap", capture_point="a"))["changed"])
        peaks = [call.args[1] for call in reserve.call_args_list]
        size = path.stat().st_size
        self.assertEqual(peaks, [3 * size, 103 * size])

    def test_a_shared_workspace_takes_a_capture_as_one_small_object(self):
        found = Site(self, {})
        raw = plant().pcap()
        (found.sources / "x.pcap").write_bytes(raw)
        request = dict(path="x.pcap", capture_point="a")
        for shared, limits in ((object(), "MAX_BYTES"), (None, "MAX_SOURCE")):
            found.workspace.shared = shared
            with patch.object(workspace, limits, len(raw) - 1), self.subTest(limits):
                error = code(self, found.workspace._run, "import", request)
                self.assertEqual((error["error"], error["limit"]), ("import_bytes", len(raw) - 1))


class Room(unittest.TestCase):
    """Results that can be made again give way to new work."""

    def setUp(self):
        self.site = Site(self, {("x.pcap", "local"): plant(4)}, decoders=2)
        self.results = self.site.workspace.repo.path / "results"
        self.jobs = self.site.workspace.repo.path / "replay-jobs"
        self.keys = []
        for row in self.site.call("query", dict(snapshot=self.site.pin))["sessions"]:
            state = self.site.call("run-job", dict(snapshot=self.site.pin, link=row["link"]))
            self.assertEqual(state["state"], "complete")
            self.keys.append(state["key"])
        self.budget = self.site.workspace.budget

    def kept(self, folder=None):
        found = {path.name for path in (folder or self.results).iterdir()}
        return [key for key in self.keys if key in found]

    def make_room(self, *, size=0, entries=0):
        """Ask for more than is free by this many bytes and entries."""
        missing = self.budget.short(0, 0)
        with self.site.workspace.repo.held():
            self.site.workspace._make_room(size - missing[0], entries - missing[1])

    def entries(self, *keys):
        """How many files and directories all results and records have but for these."""
        paths = [path for folder in (self.results, self.jobs) for path in folder.iterdir()]
        return sum(census(path).entries + 1 for path in paths if path.name not in keys)

    def test_the_oldest_results_go_first(self):
        self.make_room()
        self.assertEqual(self.kept(), self.keys)
        self.make_room(size=1)
        self.assertEqual(self.kept(), self.keys[1:])
        size = census(self.results / self.keys[1]).bytes
        self.make_room(size=size + 1)
        self.assertEqual(self.kept(), self.keys[3:])
        # Their records stay, so that a link to them still opens.
        self.assertEqual(self.kept(self.jobs), self.keys)
        opened = self.site.call("open-job", dict(snapshot=self.site.pin, key=self.keys[0]))
        self.assertEqual(opened["state"], "complete")

    def test_the_rows_of_searches_go_last(self):
        search = dict(snapshot=self.site.pin, mode="complete")
        found = self.site.call("search-transactions", search)
        rows = self.site.workspace.repo.path / transaction_store.NAME
        results = census(self.results).bytes
        self.make_room(size=results)
        self.assertEqual((self.kept(), rows.exists()), ([], True))
        # Nothing goes if even that does not help.
        self.make_room(size=2 * rows.stat().st_size)
        self.assertTrue(rows.exists())
        self.make_room(size=rows.stat().st_size)
        self.assertFalse(rows.exists())
        again = self.site.call("search-transactions", search)
        self.assertEqual(canonical(again["rows"]), canonical(found["rows"]))

    def test_a_search_counts_what_is_there_only_before_and_with_its_reservation(self):
        site, room = self.site.workspace, 5 * RESULT_PEAK
        used = self.budget.short(0, 0)[0] + self.budget.limit
        for missing, times in ((0, 2), (1, 3)):
            with (
                self.subTest(missing=missing),
                patch.object(self.budget, "limit", used + room - missing),
                patch.object(site, "limit", used + room),
                patch.object(self.budget, "count", wraps=self.budget.count) as count,
                site.searching(RESULT_PEAK, 2048),
            ):
                # After a result went, it is counted again, and all four have room.
                self.assertEqual((count.call_count, site.ahead), (times, 4))
                self.assertEqual(self.kept(), self.keys[missing:])

    def test_records_without_a_result_go_when_files_are_short(self):
        files = sum(census(self.results / key).entries + 1 for key in self.keys)
        self.make_room(entries=files + 1)
        self.assertEqual(self.kept(), [])
        self.assertEqual(self.kept(self.jobs), self.keys[1:])

    def test_a_job_that_waits_keeps_its_record(self):
        links = self.site.call("query", dict(snapshot=self.site.pin))["sessions"]
        request = dict(snapshot=self.site.pin, link=links[0]["link"], with_predecessors=True)
        waiting = self.site.call("submit-job", request)
        self.assertEqual(waiting["state"], "queued")
        # Nothing goes if that would not be enough.
        self.make_room(entries=self.entries())
        self.assertEqual(self.kept(), self.keys)
        self.make_room(entries=self.entries(waiting["key"]))
        self.assertEqual([path.name for path in self.jobs.iterdir()], [waiting["key"]])
        self.assertEqual(self.site.call("run-job", request)["state"], "complete")

    def test_what_a_case_holds_or_no_program_can_repeat_stays(self):
        row = self.site.call("query", dict(snapshot=self.site.pin))["sessions"][0]
        opened = self.site.call("open", dict(snapshot=self.site.pin, link=row["link"]))
        bundle = opened["bundles"][0]["bundle_sha256"]
        selection = dict(link=row["link"], analysis_key=self.keys[0], bundle_sha256=bundle)
        self.site.call(
            "case-export",
            dict(snapshot=self.site.pin, selections=[selection], include_raw_bytes=True),
        )
        everything = sum(census(self.results / key).bytes for key in self.keys[1:])
        other = self.site.root / "other-program"
        other.write_bytes(b"another build")
        with patch.dict(self.site.workspace.native.paths, {"pcap-bundle": other}):
            self.make_room(size=everything)
        self.assertEqual(self.kept(), self.keys)
        # Nothing goes if that would not make enough room.
        self.make_room(size=everything + 1)
        self.assertEqual(self.kept(), self.keys)
        self.make_room(size=everything, entries=self.entries(self.keys[0]))
        self.assertEqual(self.kept(), self.keys[:1])
        self.assertEqual(self.kept(self.jobs), self.keys[:1])

    def test_an_operation_makes_room_instead_of_failing(self):
        service = self.site.workspace
        for owner in (self.budget, service):
            # The desktop gives the investigation a share of its budget.
            kept = len(self.kept())
            root = self.budget.root if owner is self.budget else service.repo.path
            with (
                patch.object(workspace, "RESULT_PEAK", 4 * MIB),
                patch.object(owner, "limit", census(root).bytes + 4 * MIB - 1),
            ):
                for _ in range(2):
                    opened = self.site.call(
                        "open-job", dict(snapshot=self.site.pin, key=self.keys[0])
                    )
                    self.assertEqual(opened["state"], "complete")
            self.assertLess(len(self.kept()), kept)

    def short(self, peak):
        """Leave one byte less than an operation with this peak needs."""
        limit = census(self.budget.root).bytes + peak - 1
        return patch.object(self.budget, "limit", limit)

    def test_every_operation_makes_room(self):
        pin = self.site.pin
        for op, request, peak in (
            ("refresh", {}, 2 * MAX_DOC),
            ("quality", dict(snapshot=pin), 4 * MAX_BYTES),
            ("pin", dict(snapshot=pin), case_operations.PEAK),
        ):
            kept = len(self.kept())
            with self.subTest(op), self.short(peak):
                self.site.call(op, request)
                self.assertEqual(len(self.kept()), kept - 1)

    def test_the_results_an_operation_names_stay(self):
        first, third = (dict(snapshot=self.site.pin, key=self.keys[n]) for n in (0, 2))
        for op, request, kept in (
            ("open-job", first, [0, 2, 3]),
            ("diff-jobs", dict(old=first, new=third), [0, 2]),
        ):
            with (
                self.subTest(op),
                patch.object(workspace, "RESULT_PEAK", 4 * MIB),
                self.short(4 * MIB),
            ):
                self.site.call(op, request)
            self.assertEqual(self.kept(), [self.keys[n] for n in kept])

    def test_an_export_makes_a_missing_result_again(self):
        def export(fmt):
            kinds = ["session", "transaction", "coverage"]
            request = dict(snapshot=self.site.pin, format=fmt, kinds=kinds)
            made = self.site.call("evidence-export", request)
            return self.site.call("read-evidence-export", dict(sha256=made["sha256"], format=fmt))

        complete = export("json")
        self.assertEqual(sum(row["kind"] == "transaction" for row in complete["rows"]), 20)
        for key in self.keys:
            self.site.call("evict-job", dict(key=key))
        self.assertEqual(export("json"), complete)
        self.assertEqual(self.kept(), [])
        link = next(row["link"] for row in complete["rows"] if row["kind"] == "transaction")
        request = dict(snapshot=self.site.pin, link=link)
        resolved = self.site.call("resolve-evidence-link", request)
        self.assertEqual(resolved["value"]["id"], link["identifier"])
        # The link names the result, so it does not need the record of it.
        shutil.rmtree(self.site.workspace.repo.path / "replay-jobs")
        self.assertEqual(self.site.call("resolve-evidence-link", request), resolved)
        shutil.rmtree(self.site.workspace.repo.path / "replay-jobs", ignore_errors=True)
        other = dict(link, analysis_manifest_sha256="0" * 64)
        other = dict(other, id=digest({k: v for k, v in other.items() if k != "id"}))
        error = code(self, self.site.call, "resolve-evidence-link", dict(request, link=other))
        self.assertEqual(error["error"], "reproduction_mismatch")

    def test_an_export_says_how_many_connections_it_has_no_rows_for(self):
        def export(fmt, **more):
            request = dict(snapshot=self.site.pin, format=fmt, kinds=["transaction"], **more)
            made = self.site.call("evidence-export", request)
            read = self.site.call("read-evidence-export", dict(sha256=made["sha256"], format=fmt))
            self.assertEqual(made["decoding"], read["decoding"])
            return read["row_count"], read["decoding"]

        fields = dict(fields=["address", "value"])
        everything = dict(complete=4, incomplete=0, partial=0, pending=0, pending_modbus=0)
        self.assertEqual(export("ndjson"), (20, everything))
        self.make_room(entries=self.entries())
        nothing = dict(complete=0, incomplete=0, partial=0, pending=4, pending_modbus=4)
        self.assertEqual(export("ndjson"), (0, nothing))
        self.assertEqual(export("csv", **fields), (0, nothing))

    def test_an_export_goes_on_without_a_result_that_only_older_programs_can_repeat(self):
        self.site.call("evict-job", dict(key=self.keys[0]))
        other = self.site.root / "other"
        other.write_bytes(b"another build")
        request = dict(snapshot=self.site.pin, format="json", kinds=["transaction", "coverage"])
        with patch.dict(self.site.workspace.native.paths, {"pcap-bundle": other}):
            made = self.site.call("evidence-export", request)
        request = dict(sha256=made["sha256"], format="json")
        rows = self.site.call("read-evidence-export", request)["rows"]
        states = Counter(row["record"]["status"] for row in rows if row["kind"] == "coverage")
        self.assertEqual(states, dict(pending=1, projected=len(self.keys) - 1))


class Quality(unittest.TestCase):
    def limited(self):
        """As if a capture had more connections than the view can show."""
        return patch.object(quality, "SCOPES", 2)

    def test_too_many_connections_are_refused_before_a_packet_is_read(self):
        found = Site(self, {("x.pcap", "local"): plant()})
        with (
            self.limited(),
            patch.object(quality_headers.Pass, "frames", side_effect=AssertionError("read")),
        ):
            error = code(self, found.call, "quality", dict(snapshot=found.pin))
        self.assertEqual((error["error"], error["artifact"]), ("quality_limit", "scopes"))

    def test_a_search_says_that_the_view_is_missing(self):
        found = Site(self, {("x.pcap", "local"): plant()})
        expected = found.search()
        with self.limited():
            result = found.search()
        self.assertEqual(result["rows"], expected["rows"])
        (view,) = result["quality"]
        self.assertEqual((view["view_sha256"], view["limit"], view["rows"]), (None, "scopes", []))
        schema = Validator(read(ROOT / "docs/schemas/search-result.v4.schema.json"))
        self.assertEqual(schema.errors(result), [])

    def test_an_answer_says_that_the_view_is_missing(self):
        found = site(self, plant(3).at(200).write("0", 100, 7))
        cutoff = str(1_700_001_000 * 10**9)
        full = ask(found, shutdown_ns=cutoff)
        self.assertNotIn("capture_quality_unavailable", full["reasons"])
        with self.limited():
            answer = ask(found, shutdown_ns=cutoff)
        self.assertEqual(answer["claims"], full["claims"])
        self.assertIn("capture_quality_unavailable", answer["reasons"])
        self.assertTrue(answer["partial"])
        self.assertEqual(answer["quality"][0]["limit"], "scopes")
        schema = Validator(read(ROOT / "docs/schemas/investigation-answer.v2.schema.json"))
        self.assertEqual(schema.errors(answer), [])

    def test_the_device_map_does_not_need_the_view(self):
        found = Site(self, {("x.pcap", "local"): plant()})
        schema = Validator(read(ROOT / "docs/schemas/topology-export.v1.schema.json"))
        request = dict(snapshot=found.pin)
        for decoded in (False, True):
            if decoded:
                found.search()
            full = found.call("topology", request)
            with self.limited():
                limited = found.call("topology", request)
            self.assertEqual(schema.errors(limited), [])
            self.assertEqual(set(limited.pop("quality").values()), {None})
            self.assertNotIn(None, full.pop("quality").values())
            self.assertEqual(limited, full)
            protocols = {edge["protocol"] for edge in full["edges"]}
            self.assertEqual(protocols, {"modbus" if decoded else "undecided"})

    def test_the_packets_are_read_once_until_a_source_changes(self):
        found = Site(self, {("x.pcap", "local"): plant()})
        request = dict(snapshot=found.pin)
        first = found.call("quality", request)
        frames = quality_headers.Pass.frames
        with patch.object(
            quality_headers.Pass, "frames", autospec=True, side_effect=frames
        ) as reads:
            self.assertEqual(found.call("quality", request), first)
            reads.assert_not_called()
            # A new result changes only the other half of the view.
            found.search()
            second = found.call("quality", request)
            self.assertEqual(second["receipt"], first["receipt"])
            self.assertNotEqual(second["replay"], first["replay"])
            reads.assert_not_called()
            repo = found.workspace.repo
            (data,) = repo.open_snapshot(repo.load(), found.pin)[1].values()
            options = dict(
                source_bytes=MAX_SOURCE,
                bin_ns=1_000_000_000,
                max_bins=4096,
                max_scopes=quality.SCOPES,
                automatic=True,
            )
            for _ in range(2):
                kept = found.workspace.quality.frames(data, found.workspace.native.flag, **options)
                for part in ("members", "rows"):
                    # A view may add to its copy.
                    self.assertNotIn("extra", kept[part][0])
                    kept[part][0]["extra"] = 1
            reads.assert_not_called()
            found.workspace.quality = quality.Passes()
            self.assertEqual(found.call("quality", request), second)
            self.assertEqual(reads.call_count, 1)
            (source,) = found.workspace.repo.path.glob("work/*/sources/0.pcap")
            raw = bytearray(source.read_bytes())
            raw[24 + 8] ^= 1  # The captured length of the first packet.
            source.chmod(0o600)
            source.write_bytes(raw)
            self.assertEqual(code(self, found.call, "quality", request)["error"], "input_damaged")
            self.assertEqual(reads.call_count, 1)

    def test_the_last_passes_are_kept_up_to_a_size(self):
        captures = {(f"{n}.pcap", "local"): plant(n) for n in (1, 2, 3)}
        found = Site(self, captures)
        packets = [len(capture.records) for capture in captures.values()]
        inputs = {
            item["entry"]["epoch"]: name
            for name, item in found.workspace.repo.open_snapshot(
                found.workspace.repo.load(), found.pin
            )[1].items()
        }
        self.assertEqual(len(inputs), 3)
        with patch.object(quality, "_KEPT", sum(packets) - 1):
            for name in inputs.values():
                found.call("quality", dict(snapshot=found.pin, input=name))
        self.assertEqual(len(found.workspace.quality.kept), 2)
        with patch.object(quality, "_KEPT", 0):
            found.call("quality", dict(snapshot=found.pin, input=name))
        self.assertEqual(len(found.workspace.quality.kept), 1)


if __name__ == "__main__":
    unittest.main()
