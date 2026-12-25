"""The quality view, the topology and the process timeline of connections that are too long for
one replay say the same as for one that is not."""

import random
import unittest
from collections import Counter
from unittest.mock import patch

from tools.desktop.investigation import (
    case_reader,
    job_key,
    quality_evidence,
    semantic_search,
    timeline_service,
)
from tools.desktop.investigation.common import Problem, canonical, read
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.captures import SECOND, START, Plant, Site, register, register_map
from tools.tests.test_parts import small

LOST = (10, 33, 34)


def plant(polls=60, bulk=False):
    """One long connection with some lost packets, and a short one."""
    built = Plant().connect("a").connect("b", client="192.0.2.9")
    if bulk:
        built.connect("bulk", client="192.0.2.10", service=443)
    for n in range(polls):
        built.at(1 + n).read("a", 100, 1000 + n, lost=[n % 2] if n in LOST else [])
        if bulk:
            built.send("bulk", 1, b"\xee" * 200)
    return built.read("b", 7, 7).close("a").close("b")


def schema(name):
    return Validator(read(ROOT / f"docs/schemas/{name}.v1.schema.json"))


def damaged(seed):
    """A connection with bursts of lost packets, which may have begun before the capture."""
    rng = random.Random(seed)
    built, burst = Plant().connect("a"), 0
    for n in range(120):
        if rng.random() < 0.06:
            burst = rng.choice([1, 1, 2, 5, 25])
        lost = rng.choice([[0], [1], [0, 1]]) if burst else []
        burst = max(0, burst - 1)
        built.at(1 + n).read("a", 100, 1000 + n, lost=lost, tid=rng.choice([None, 0]))
    built.close("a")
    if rng.random() < 0.5:
        del built.records[:5]
    if rng.random() < 0.3:
        del built.records[-4:]
    return built


class Findings(unittest.TestCase):
    def test_each_observation_is_told_once_whatever_the_parts(self):
        def about(row):
            packets = tuple(map(tuple, row["packets"]))
            return row["metric"], row["reason"], row.get("direction"), packets, row.get("length")

        for seed in range(4):
            site = Site(self, {("x.pcap", "local"): damaged(seed)})
            workspace = site.workspace
            snapshot, inputs = workspace.repo.open_snapshot(workspace.repo.load(), site.pin)
            ((_, data),) = inputs.items()
            ((session, _),) = semantic_search.sessions(data).items()

            def observed(part=None, data=data, session=session, snapshot=snapshot, ws=workspace):
                job = job_key.envelope(snapshot, data, session, part=part)
                return Counter(map(about, quality_evidence.observe(ws.replays.read_result(job))))

            site.search()
            whole = observed()
            self.assertGreater(len(whole), 3)
            for size in (40, 70):
                with self.subTest(seed=seed, size=size), small(size):
                    site.search()
                    found = Counter()
                    for part in workspace.parts.plan(data, [session])[0]:
                        found += observed(part.inputs())
                    self.assertEqual(set(found.values()), {1})
                    # A part can match requests that are ambiguous in the whole connection.
                    self.assertLessEqual({row[0] for row in found - whole}, {"inferred_loss"})
                    # A request at the very end may have lost its response in the next part.
                    self.assertLessEqual((whole - found).total(), 1)


class Views(unittest.TestCase):
    def site(self, built=None, packets=40):
        limit = small(packets)
        limit.start()
        self.addCleanup(limit.stop)
        self.request = {}
        site = Site(
            self,
            {("x.pcap", "local"): built or plant()},
            model=register_map(register("setpoint", 100)),
        )
        self.request = dict(snapshot=site.pin)
        return site

    def quality(self, site):
        """The view, and what replays say in it."""
        rows, cursor = [], {}
        while cursor is not None:
            found = site.call("quality", dict(self.request, **cursor))
            self.assertEqual(schema("quality-view").errors(found), [])
            rows += found["rows"]
            cursor = found["next_cursor"] and dict(cursor=found["next_cursor"])
        metrics = ("stream.gap", "stream.conflict", "coverage.boundary", "extent", "inferred_loss")
        return found, [row for row in rows if row["metric"] in metrics]

    def test_the_quality_view_has_what_searches_decoded(self):
        def losses(rows):
            return Counter(
                (row["metric"], row["reason"], row["bin_start_ns"], str(row["count"]))
                for row in rows
            )

        whole = self.site(packets=10_000)
        whole.search()
        view, expected = self.quality(whole)
        self.assertEqual((view["replay"]["replayed"], view["replay"]["partly_replayed"]), (2, 0))
        site = self.site()
        view, rows = self.quality(site)
        self.assertEqual((view["replay"]["replayed"], view["replay"]["not_replayed"]), (0, 2))
        # Only the parts of a short time are decoded.
        window = dict(time_ns=[str(START + 30 * SECOND), str(START + 36 * SECOND)])
        site.search(selector=window)
        view, rows = self.quality(site)
        self.assertEqual(view["replay"]["partly_replayed"], 1)
        self.assertIn("partly_replayed", {row["reason"] for row in rows})
        self.assertIn("missing_capture_bytes", {row["reason"] for row in rows})
        site.search()
        view, rows = self.quality(site)
        self.assertEqual((view["replay"]["replayed"], view["replay"]["partly_replayed"]), (2, 0))
        self.assertEqual(losses(rows), losses(expected))
        manifests = view["replay"]["manifests"]
        self.assertGreater(sum("part" in item for item in manifests), 3)
        self.assertEqual(len({item["session"] for item in manifests}), 2)

    def test_one_session_with_too_much_to_say_costs_no_other(self):
        site = self.site()
        site.search()
        with patch("tools.desktop.investigation.quality_replay._PARTS", 2000):
            view, rows = self.quality(site)
        self.assertEqual({row["reason"] for row in rows}, {"too_many_findings"})
        self.assertEqual(len(view["replay"]["manifests"]), 1)

    def test_the_topology_knows_the_protocol(self):
        site = self.site()

        def edges():
            graph = site.call("topology", dict(self.request))
            return Counter((edge["protocol"], edge["initiator_basis"]) for edge in graph["edges"])

        self.assertEqual({protocol for protocol, _ in edges()}, {"undecided"})
        site.search()
        self.assertEqual({protocol for protocol, _ in edges()}, {"modbus"})

    def test_a_timeline_has_all_of_it(self):
        def content(report):
            return [
                [row["kind"], row["time"], row["raw_words"], row["address"], row["reason"]]
                for row in report["rows"]
            ]

        whole = self.site(packets=10_000).call("timeline", dict(self.request))
        self.assertEqual(len(whole["jobs"]), 2)
        site = self.site()
        report = site.call("timeline", dict(self.request))
        self.assertEqual(schema("process-timeline").errors(report), [])
        self.assertGreater(len(report["jobs"]), 4)
        self.assertCountEqual(content(report), content(whole))
        self.assertEqual(len(report["series"]), len(whole["series"]))
        self.assertEqual(report["omitted"], [])

    def test_a_short_time_of_it_becomes_a_case(self):
        site = self.site(plant(150))
        window = [str(START + 30 * SECOND), str(START + 36 * SECOND)]
        request = dict(self.request, selector=dict(time_ns=window))
        # What a timeline says about the quality depends on what is decoded, so all is.
        whole = site.call("timeline", dict(self.request))
        report = site.call("timeline", request)
        self.assertGreater(len(report["rows"]), 3)
        self.assertLess(len(report["jobs"]), len(whole["jobs"]) / 2)
        receipt = site.call("timeline-case", request)
        raw = (site.workspace.budget.root / receipt["file"]).read_bytes()
        checked = case_reader.verify(
            raw, receipt["manifest_sha256"], call=site.workspace.native, root=site.root
        )
        del report["edges"]
        self.assertEqual(canonical(checked["timeline"]), canonical(report))
        self.assertEqual({f["reproduction"] for f in checked["findings"]}, {"reproduced"})

    def test_a_long_transfer_is_named_and_left_out(self):
        site = self.site(plant(bulk=True))
        report = site.call("timeline", dict(self.request))
        self.assertEqual([row["reason"] for row in report["omitted"]], ["no_modbus_sign"])
        self.assertEqual(schema("process-timeline").errors(report), [])
        self.assertGreater(len(report["rows"]), 100)

    def test_more_parts_than_a_timeline_takes(self):
        site = self.site()
        with (
            patch.object(timeline_service, "MAX_REPLAYS", 3),
            self.assertRaises(Problem) as caught,
        ):
            site.call("timeline", dict(self.request))
        self.assertEqual(caught.exception.code, "timeline_limit")
        self.assertEqual(caught.exception.details["field"], "replays")


if __name__ == "__main__":
    unittest.main()
