"""One device in a capture that has too many other connections for a view of all of them."""

import json
import threading
import unittest
from unittest.mock import patch

from tools.desktop.investigation import (
    quality,
    quality_frames,
    semantic_search,
    topology_graph,
)
from tools.desktop.investigation.common import Problem, canonical
from tools.desktop.investigation.quality_headers import Pass
from tools.schemas import Validator
from tools.tests import ROOT, test_quality_growth, test_rotation_store
from tools.tests.captures import SECOND, START, Plant, Site, register_map
from tools.tests.test_parts import small

DEVICE = dict(address="192.0.2.2", port=502)


def busy(others=6):
    """A polled device with a lost reply and a cut one, between connections to somebody else."""
    built = Plant().connect("a")
    for n in range(others):
        built.at(n).connect(n, client=f"10.0.0.{n + 1}", server="198.51.100.7", service=443)
        built.send(n, 0, b"x" * 40, lost=n % 2 == 0)
        built.send(n, 0, b"y" * 40, snap=70)
        built.at(n + 0.5).read("a", 100, 1000 + n)
    built.at(others).read("a", 100, 7, lost=(1,)).read("a", 100, 8)
    return built.at(others + 1).read("a", 100, 9).write("a", 100, 10).read("a", 100, 10).close("a")


def crowd(plant, file, count):
    for n in range(count):
        name = f"{file}.{n}"
        plant.connect(name, client=f"10.1.{file}.{n + 1}", server="198.51.100.9", service=443)
        plant.send(name, 0, b"q" * 10)


class FocusedRows(test_quality_growth.QualityGrowth):
    """What some files show of some sessions is what the whole view has of them."""

    # The tests of the base class are its own.
    test_the_view_does_not_depend_on_how_the_rotation_grew = None

    def of(self, data, names):
        known = semantic_search.sessions(data)
        sessions = {name: known[name] for name in names}
        first = min(row["birth_member"] for row in sessions.values())
        last = max(row["member"] for row in sessions.values())
        members = set(range(first, last + 1))
        with patch.object(quality_frames.Fold, "_member", autospec=True) as reads:
            reads.side_effect = self.read
            focus = quality_frames.focus(data, sessions, members, self.flag)
        status = {item["member"]: item["status"] for item in data["objects"]}
        self.assertEqual(
            {call.args[2] for call in reads.call_args_list},
            {n for n in members if status[n] == "committed"},
        )
        return focus

    def check(self, gap=None):
        self.read = quality_frames.Fold._member
        self.grow(gap=gap)
        for data in self.data:
            full = quality_frames.build(data, flag=self.flag, automatic=True)
            shown = sorted({row["session"] for row in full["rows"] if row["session"]})
            for names in [shown, *([name] for name in shown)]:
                focus = self.of(data, names)
                self.assertEqual(focus["bin_ns"], full["bin_ns"])

                def told(view, names=names):
                    return sorted(canonical(row) for row in view["rows"] if self.counts(row, names))

                self.assertEqual(told(focus), told(full))
                self.assertLessEqual({r["session"] for r in focus["rows"]}, {None, *names})

    @staticmethod
    def counts(row, names):
        """Whether a timeline of these sessions looks at it."""
        if row["session"] is None:
            files = ("chain_gap", "member_boundary")
            return row["scope"] == "member" and row["reason"] in files
        # Only a pass over all files knows that a gap ended a session.
        return row["session"] in names and row["metric"] != "session_end"

    def test_a_growing_rotation(self):
        self.check()

    def test_a_rotation_with_a_missing_file(self):
        self.check(gap=4)

    def test_the_ends_of_a_session_are_told_without_its_packets(self):
        self.grow()
        data, metrics = self.data[-1], ("boundary", "session_end")
        full = quality_frames.build(data, flag=self.flag, automatic=True)
        for name, row in semantic_search.sessions(data).items():
            for n in range(row["birth_member"], row["member"] + 1):
                with self.subTest(session=name, file=n), patch.object(Pass, "frames") as read:
                    focus = quality_frames.focus(data, {name: row}, set(), self.flag)
                    read.assert_not_called()
                told, want = (
                    [r for r in view["rows"] if r["session"] == name and r["metric"] in metrics]
                    for view in (focus, full)
                )
                self.assertEqual(sorted(map(canonical, told)), sorted(map(canonical, want)))
                self.assertTrue(told)

    def test_many_seconds_make_wider_bins(self):
        self.grow()
        data = self.data[-1]
        known, everything = semantic_search.sessions(data), set(range(1, self.count + 1))
        widths = []
        for most in (4096, 5, 2):
            with patch.object(quality_frames, "MAX_BINS", most):
                focus = quality_frames.focus(data, known, everything, self.flag)
                full = quality_frames.build(data, max_bins=most, automatic=True)
            self.assertEqual(focus["bin_ns"], full["bin_ns"])
            widths.append(focus["bin_ns"] // SECOND)
        self.assertEqual(widths, [1, 60, 3600])

    def test_only_the_files_that_are_read_count_against_the_bytes(self):
        self.grow()
        data = self.data[-1]
        known = semantic_search.sessions(data)
        one = next(iter(known))
        size = sum(item["bytes"] for item in data["objects"])
        with patch.object(quality_frames, "MAX_SOURCE", size - 1):
            focus = quality_frames.focus(data, {one: known[one]}, {1}, self.flag)
            self.assertTrue(focus["rows"])
            with self.assertRaises(Problem) as caught:
                everything = set(range(1, self.count + 1))
                quality_frames.focus(data, {one: known[one]}, everything, self.flag)
        self.assertEqual(caught.exception.artifact, "source_bytes")


class LongConnection(test_rotation_store.Rotation):
    """A connection over many files, divided into parts, of which a period needs some."""

    count = 12

    def setUp(self):
        self.schema = Validator(
            json.loads((ROOT / "docs/schemas/process-timeline.v1.schema.json").read_text())
        )

    def record(self, build, gaps=()):
        plant, files = Plant(), []
        for n in range(1, self.count + 1):
            build(plant.at(50 * n), n)
            files.append(plant.pcap())
            plant.records = []
        with patch("tools.tests.test_rotation_store.recorded", lambda _: files):
            super().setUp()
        self.supply(*(n for n in range(1, self.count + 1) if n not in gaps))
        return self.add(self.count, gaps=gaps)

    def timeline(self, first, last, **request):
        window = [str(START + first * SECOND), str(START + last * SECOND)]
        selector = dict(server=DEVICE, time_ns=window)
        return self.site.call(
            "timeline", dict(snapshot=self.site.pin, selector=selector, **request)
        )

    def opened(self, report):
        """How many sessions the map shows for each edge that the timeline names."""
        return [
            len(self.site.call("topology", dict(snapshot=self.site.pin, edge=edge))["sessions"])
            for edge in report["edges"].values()
        ]

    @staticmethod
    def polled(plant, n):
        if n == 1:
            plant.connect("a", handshake=False)
        crowd(plant, n, 2)
        for i in range(40):
            plant.at(50 * n + i).read("a", 100, n, lost=(1,) if (n, i) == (6, 20) else ())

    def test_a_period_tells_the_same_of_the_connection(self):
        self.record(self.polled)
        read, original = [], Pass.frames

        def frames(scan, path, *rest):
            read.append(int(path.stem))
            return original(scan, path, *rest)

        with small(40):
            whole = self.timeline(300, 325)
            with patch.object(quality, "SCOPES", 6), patch.object(Pass, "frames", frames):
                part = self.timeline(300, 325)
            self.assertEqual(self.opened(whole), [1])
        self.assertTrue({6} <= set(read) < set(range(2, self.count)), read)
        self.assertEqual([row["limit"] for row in part["inputs"]], ["scopes"])
        for name in ("rows", "history", "interpretations", "series", "unknown_time", "edges"):
            self.assertEqual(part[name], whole[name], name)
        shown = {row["session"] for row in whole["rows"]} | {None}
        bands = [band for band in whole["bands"] if band["session"] in shown]
        self.assertEqual(part["bands"], bands)
        reasons = {band["reason"] for band in bands}
        replayed = "response_may_lie_in_transport_loss"
        self.assertLessEqual({"midstream_start", "unclosed_end", replayed}, reasons)

    def test_an_edge_opens_after_other_parts_were_decoded(self):
        self.record(self.polled)
        with small(40):
            for scopes in (4096, 6):
                with self.subTest(scopes=scopes), patch.object(quality, "SCOPES", scopes):
                    self.assertEqual(self.opened(self.timeline(300, 325)), [1])
                    self.timeline(100, 200)
                    self.assertEqual(self.opened(self.timeline(300, 325)), [1])

    def test_an_edge_opens_with_an_earlier_connection_of_its_client(self):
        def build(plant, n):
            crowd(plant, n, 1)
            if n in (1, 8):
                plant.connect(n).read(n, 100, n).close(n)

        self.record(build)
        with patch.object(quality, "SCOPES", 0):
            # The map does not know yet what the other one is.
            self.assertEqual(self.opened(self.timeline(400, 410)), [1])
            self.timeline(0, 1000)
            self.assertEqual(self.opened(self.timeline(400, 410)), [2])

    def test_a_missing_file_does_not_fill_the_map(self):
        self.record(lambda plant, n: crowd(plant, n, 12 if n == 1 else 1), gaps=(3,))
        window = [str(START + 100 * SECOND), str(START + 101 * SECOND)]
        request = dict(snapshot=self.site.pin, time_ns=window)
        full = self.site.call("topology", request)
        self.assertEqual(sum(edge["sessions"] for edge in full["edges"]), 1)
        self.assertGreater(len(full["nodes"]), 2)
        self.site.workspace._graph_view = None
        with patch.object(topology_graph, "MAX_SESSIONS", 12):
            self.assertEqual(self.site.call("topology", request), full)
        # The addresses that the gap leaves open have a limit of their own.
        self.site.workspace._graph_view = None
        with (
            patch.object(topology_graph, "MAX_SESSIONS", 5),
            self.assertRaises(Problem) as caught,
        ):
            self.site.call("topology", request)
        self.assertEqual(caught.exception.artifact, "endpoints")

    def test_a_document_that_is_too_large(self):
        self.record(self.polled)
        original = quality._bounded

        def bounded(view):
            if "limit" not in view:
                quality.quality_headers.limit("document_bytes", 1)
            return original(view)

        with small(40), patch.object(quality, "_bounded", bounded):
            report = self.timeline(300, 325)
        self.assertEqual([row["limit"] for row in report["inputs"]], ["document_bytes"])
        self.assertEqual(self.schema.errors(report), [])


class BusyCaptures(unittest.TestCase):
    def setUp(self):
        captures = {("x.pcap", "x"): busy(), ("y.pcap", "y"): busy(1)}
        self.site = Site(self, captures, model=register_map())

    def timeline(self, op="timeline", **request):
        selector = dict(server=DEVICE) | request.pop("selector", {})
        return self.site.call(op, dict(snapshot=self.site.pin, selector=selector, **request))

    def test_the_timeline_of_a_device_is_the_same(self):
        window = [str(START + 3 * SECOND), str(START + 9 * SECOND)]
        for selector in ({}, dict(time_ns=window)):
            for candidates in (False, True):
                request = dict(selector=selector, candidates=candidates)
                with self.subTest(**request):
                    whole = self.timeline(**request)
                    with patch.object(quality, "SCOPES", 6):
                        part = self.timeline(**request)
                    for name in ("history", "interpretations", "series", "unknown_time", "edges"):
                        self.assertEqual(part[name], whole[name], name)
                    limits = sorted(row.get("limit", "") for row in part["inputs"])
                    self.assertEqual(limits, ["", "scopes"])
                    shown = {row["session"] for row in part["rows"]} | {None}
                    mine = [band for band in whole["bands"] if band["session"] in shown]
                    self.assertLess(len(mine), len(whole["bands"]))
                    kept = {band["id"] for band in mine}
                    self.assertLessEqual(kept, {band["id"] for band in part["bands"]})
                    self.assertTrue(any(band["breaks_series"] for band in mine))
                    # Only what is missing in other connections is not named.
                    for row in whole["rows"]:
                        row["intervals"] = [i for i in row["intervals"] if i in kept]
                    self.assertEqual(part["rows"], whole["rows"])

    def test_a_case_still_needs_the_whole_view(self):
        with patch.object(quality, "SCOPES", 6), self.assertRaises(Problem) as caught:
            self.timeline("timeline-case")
        self.assertEqual(caught.exception.code, "quality_limit")

    def test_the_map_counts_what_a_filter_leaves(self):
        pin, call = self.site.pin, self.site.call
        with patch.object(topology_graph, "MAX_SESSIONS", 4):
            for request in ({}, dict(protocol="tcp")):
                with self.subTest(**request), self.assertRaises(Problem) as caught:
                    call("topology", dict(snapshot=pin, **request))
                self.assertEqual(
                    (caught.exception.code, caught.exception.action),
                    ("view_limit", "choose_period"),
                )
            window = [str(START), str(START + SECOND // 4)]
            found = call("topology", dict(snapshot=pin, time_ns=window))
            self.assertEqual(sum(edge["sessions"] for edge in found["edges"]), 4)
            # No map can show the edge of a session. The rest of the timeline is there.
            self.assertEqual(self.timeline()["edges"], {})
        # So can a device be named: only the devices count, of which there are 13 here.
        named = dict(snapshot=pin, address=DEVICE["address"])
        with patch.object(topology_graph, "MAX_SESSIONS", 7):
            self.assertEqual(call("endpoints", named)["total"], 2)
        with patch.object(topology_graph, "MAX_SESSIONS", 4), self.assertRaises(Problem) as caught:
            call("endpoints", named)
        self.assertEqual(caught.exception.artifact, "endpoints")

    def test_a_map_of_all_is_refused_before_the_packets_are_read(self):
        with (
            patch.object(topology_graph, "MAX_SESSIONS", 4),
            patch.object(quality, "build") as view,
        ):
            with self.assertRaises(Problem) as caught:
                self.site.call("topology", dict(snapshot=self.site.pin))
            self.assertEqual(caught.exception.code, "view_limit")
            view.assert_not_called()

    def test_another_problem_of_the_view_is_not_hidden(self):
        problem = Problem("source_mismatch", "stored_source", "restore_dependency")
        with (
            patch.object(quality, "build", side_effect=problem),
            self.assertRaises(Problem) as caught,
        ):
            self.timeline()
        self.assertIs(caught.exception, problem)

    def test_another_problem_of_the_map_is_not_hidden(self):
        problem = Problem("pinned_executable_mismatch", "pcap-history", "register_executable")
        with (
            patch.object(topology_graph.Graph, "render", side_effect=problem),
            self.assertRaises(Problem) as caught,
        ):
            self.timeline()
        self.assertIs(caught.exception, problem)

    def test_a_growing_capture_is_checked(self):
        self.timeline()
        workspace = self.site.workspace
        snapshot, inputs = workspace.repo.open_snapshot(workspace.repo.load(), self.site.pin)
        data = next(iter(inputs.values()))
        limit = Problem("quality_limit", "scopes", "increase_limit")
        quality.focused(workspace, snapshot, data | dict(live={}), [], limit)
        with patch.object(quality, "inspect_file", return_value=(0, "")):
            quality.focused(workspace, snapshot, data, [], limit)
            with self.assertRaises(Problem) as caught:
                quality.focused(workspace, snapshot, data | dict(live={}), [], limit)
        self.assertEqual(caught.exception.code, "source_mismatch")

    def test_the_services_of_a_server(self):
        row = next(iter(semantic_search.sessions(self.data()).values()))
        rows = {
            str(n): row | dict(responder=dict(address=DEVICE["address"], port=1 + n % 3))
            for n in range(9)
        }
        with patch.object(semantic_search, "sessions", return_value=rows):
            found = topology_graph.endpoints({"x": self.data()})
            services = [node["services"] for node in found.values()]
            self.assertIn([1, 2, 3], services)
            flag = threading.Event()
            flag.set()
            with self.assertRaises(Problem):
                topology_graph.endpoints({"x": self.data()}, flag)

    def data(self):
        repo = self.site.workspace.repo
        return next(iter(repo.open_snapshot(repo.load(), self.site.pin)[1].values()))


class QuietDevice(unittest.TestCase):
    def test_a_quiet_connection_stays_one_among_very_many_packets_of_others(self):
        """A device that is asked every 20 seconds. The packets between say nothing about it."""
        plant = Plant().connect("other", client="10.0.0.1", server="198.51.100.7", service=443)
        packet = plant.records[-1][1]
        plant.connect("a")
        for n in range(3):
            plant.at(20 * n + 1).read("a", 100, n)
            plant.records += [(plant.now + 100 * k, packet, len(packet)) for k in range(100_050)]
        site = Site(self, {("busy.pcap", "tap"): plant})
        found = site.search(selector=dict(address="192.0.2.2", port=502))
        counts = found["counts"]
        self.assertEqual((counts["candidates"], counts["verified_pairs"]), (1, 3))
        self.assertEqual((counts["candidate_pairs"], found["coverage"]), (0, "complete"))


if __name__ == "__main__":
    unittest.main()
