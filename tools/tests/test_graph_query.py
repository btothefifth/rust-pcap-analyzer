"""Workspace contract for reusable scoped graphs and contributor verification."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import topology_fixture as fixture
from tools.desktop.investigation import topology_graph, topology_index
from tools.desktop.investigation.common import Problem
from tools.desktop.workspace import Workspace
from tools.tests.native import binary


class GraphQuery(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.ws = Workspace(root, fixture.ROOT, binary().parent, max_bytes=224 << 20)
        self.call = self.ws.call
        for point in fixture.POINTS:
            self.call("import", dict(path=f"{point}.json"))
        self.pin = self.call("refresh", {})["snapshot"]
        self.view = self.call("topology", dict(snapshot=self.pin, vlan=10, capture_point="alpha"))
        self.nodes = {n["address"]: n["id"] for n in self.view["nodes"]}
        self.request = dict(
            schema=topology_index.SCHEMA,
            operation="two_hop",
            snapshot=self.pin,
            start=self.nodes[fixture.NAT],
            filters=self.view["filters"],
        )

    def test_scoped_two_hop_and_common_neighbors_reuse_all_edges(self):
        expected = set(self.nodes.values()) - {self.nodes[fixture.NAT], self.nodes[fixture.CLIENT]}
        self.view["edges"][0]["link"]["filters"]["vlan"] = 200
        result = self.call("graph-query", self.request)
        self.assertTrue(self.ws.graph_metrics["reused"])
        self.assertEqual({r["node"] for r in result["rows"]}, expected)
        self.assertEqual(result["overflow"], 0)
        self.assertEqual(self.call("graph-query", self.request), result)
        small = self.call("graph-query", dict(self.request, limits={"results": 1}))
        self.assertEqual(small["overflow"], len(expected) - 1)
        target = min(expected)
        common = self.call(
            "graph-query", dict(self.request, operation="common_neighbors", target=target)
        )
        (row,) = common["rows"]
        self.assertEqual(row["node"], self.nodes[fixture.CLIENT])
        self.assertEqual(row["order"], "ambiguous")
        for witness in row["witnesses"]:
            self.assertIsNotNone(witness["timestamp_ns"])
            page = self.call("topology", dict(snapshot=self.pin, edge=witness["edge"]))
            self.assertIn(witness["link"], [s["link"] for s in page["sessions"]])
        other = dict(self.request, filters={"capture_point": "bravo"})
        self.assertFalse(self.call("graph-query", other)["rows"])
        self.assertFalse(self.ws.graph_metrics["reused"])
        self.assertEqual(self.call("graph-query", self.request), result)
        self.assertFalse(self.ws.graph_metrics["reused"])

    def test_deadline_includes_snapshot_verification(self):
        original = self.ws.repo.open_snapshot
        with patch.object(topology_index, "monotonic_ns", return_value=0) as clock:

            def slow_open(*args, **options):
                clock.return_value = 60_000_000_000
                return original(*args, **options)

            with (
                patch.object(self.ws.repo, "open_snapshot", slow_open),
                self.assertRaises(Problem) as caught,
            ):
                self.call("graph-query", dict(self.request, limits={"time_ms": 1}))
            self.assertEqual(caught.exception.artifact, "time_ms")

    def test_invalid_requests_limits_and_deadline(self):
        for field in ("visited_edges", "expansions", "nodes"):
            with self.assertRaises(Problem) as err:
                self.call("graph-query", dict(self.request, limits={field: 1}))
            self.assertEqual((err.exception.code, err.exception.artifact), ("view_limit", field))
        with (
            patch.object(topology_index, "monotonic_ns", side_effect=[0, 99_000_000_000]),
            self.assertRaisesRegex(Problem, "view_limit"),
        ):
            self.call("graph-query", self.request)
        for bad in (
            dict(operation="route"),
            dict(schema="v2"),
            dict(target=self.request["start"]),
            dict(limits=dict(results=True)),
            dict(filters={"max_edges": 0}),
        ):
            with self.assertRaisesRegex(Problem, "invalid_request"):
                self.call("graph-query", self.request | bad)
        with (
            patch.object(topology_graph, "identity", return_value={}),
            self.assertRaisesRegex(Problem, "projection_mismatch"),
        ):
            self.call("graph-query", self.request)

    def test_replay_eviction_and_verified_contributor(self):
        before = self.call("graph-query", self.request)
        original = before["rows"][0]["witnesses"][0]
        link = original["link"]
        job = dict(snapshot=self.pin, link=link, limits=dict(max_bytes=8 << 20, timeout_ms=20000))
        result = self.call("run-job", job)
        self.assertEqual(result["state"], "complete")
        with self.assertRaisesRegex(Problem, "projection_changed"):
            self.call("topology", dict(snapshot=self.pin, edge=original["edge"]))
        updated = self.call("graph-query", self.request)
        self.assertNotEqual(updated["contributions_sha256"], before["contributions_sha256"])
        selected = self.call("topology", dict(snapshot=self.pin, protocol="modbus"))
        (edge,) = selected["edges"]
        detail = dict(snapshot=self.pin, edge=edge["link"], link=link)
        (row,) = self.call("topology", detail)["rows"]
        self.assertTrue(self.ws.graph_metrics["reused"])
        evidence = self.call(
            "evidence",
            dict(
                snapshot=self.pin,
                link=link,
                analysis_key=row["analysis_key"],
                bundle_sha256=row["bundle_sha256"],
                references=[row["value_reference"]],
                bases=["source_records", "reproduced_derivation"],
            ),
        )
        self.assertEqual({v["outcome"] for v in evidence["results"]}, {"verified"})
        self.assertEqual(self.call("evict-job", dict(key=result["key"]))["outcome"], "evicted")
        with self.assertRaisesRegex(Problem, "projection_changed"):
            self.call("topology", detail)
        self.assertEqual(self.call("graph-query", self.request), before)
        replay = self.call("run-job", job)
        self.assertEqual(replay["manifest_sha256"], result["manifest_sha256"])
        self.assertEqual(self.call("graph-query", self.request), updated)
