"""Wire counts and replay decisions from the same bounded graph query."""

import json
import tempfile
import unittest
from collections import Counter
from functools import partial
from pathlib import Path
from struct import pack
from unittest.mock import patch

from scripts import fixture_builder as build
from scripts import topology_fixture as fixture
from scripts.make_rotated_fixtures import declaration
from tools.desktop.investigation import quality_frames, quality_replay, semantic_search
from tools.desktop.investigation import topology_graph as graph
from tools.desktop.investigation.common import Problem, canonical, digest
from tools.desktop.workspace import Workspace
from tools.tests.native import binary


def _by_address(view, address):
    return [node for node in view["nodes"] if node.get("address") == address]


class NativeGraph(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        engine = binary("pcap-history")
        self.workspace = Workspace(
            self.root / "workspace", fixture.ROOT, engine.parent, max_bytes=320 << 20
        )
        self.call = self.workspace.call
        self.call("init", {})
        self.keys = {
            p: self.call("import", dict(path=p + ".json"))["input"] for p in fixture.POINTS
        }
        self.pin = self.call("refresh", {})["snapshot"]
        repo = self.workspace.repo
        self.snapshot, self.inputs = repo.open_snapshot(repo.load(), self.pin)
        self.raw = semantic_search.sessions(self.inputs[self.keys["alpha"]])
        self.by_port = {r["initiator"]["port"]: r for r in self.raw.values()}
        self.assertEqual(len(self.raw), len(fixture.FLOWS))

    def render(self, *, annotations=None, quality=None, **request):
        g = graph.Graph(
            self.snapshot,
            self.inputs,
            service=self.workspace.replays,
            annotations=annotations,
            quality=quality,
        )
        request = dict(snapshot=self.pin, **request)
        g.rows = graph.Rows(graph.Request(self.pin, request))
        for data in self.inputs.values():
            readings = quality_replay.Readings(self.workspace, self.snapshot, data)
            for session, row in semantic_search.sessions(data).items():
                for reading in readings.of(session, row)[0]:
                    rows = partial(readings.rows, reading)
                    g.cache_projection(session, reading, rows)
        return g.render(request)

    def job(self, name):
        sid = self.by_port[fixture.port(name)]["identity"]
        link = dict(snapshot=self.pin, input=self.keys["alpha"], session=sid)
        result = self.call(
            "run-job",
            dict(snapshot=self.pin, link=link, limits=dict(max_bytes=8 << 20, timeout_ms=20000)),
        )
        self.assertEqual(result["state"], "complete", result)
        return result["key"]

    def test_fixture_and_journal_summary(self):
        for name, data in fixture.generate().items():
            self.assertEqual((fixture.ROOT / name).read_bytes(), data)
        sample = Path(__file__).parent / "fixtures/schema_samples/history-opening.v1.json"
        self.assertEqual(
            self.workspace.native(
                "pcap-history", "opening", fixture.ROOT / "1.pcap", self.root / "history"
            ),
            json.loads(sample.read_bytes()),
        )

    def test_multichain_counts_from_committed_sessions(self):
        view = self.render()
        self.assertEqual(view, self.render())
        self.assertEqual(view["snapshot"], self.pin)
        self.assertEqual({e["revision"] for e in self.snapshot["inputs"]}, {"1"})
        nodes = {n["id"]: n for n in view["nodes"]}
        self.assertEqual(set(nodes), set(graph.endpoints(self.inputs)))
        self.assertEqual(
            {
                (n["capture_point"], tuple(n["scope"]["vlans"]))
                for n in _by_address(view, fixture.NAT)
            },
            {(point, (vlan,)) for point in fixture.POINTS for vlan in (10, 20)},
        )
        self.assertEqual({n["kind"] for n in nodes.values()}, {"observed_endpoint"})
        self.assertEqual(view["overflow"], dict(nodes=0, edges=0, sessions=0))
        found = set()
        for edge in view["edges"]:
            key = edge["input"]
            a, b = nodes[edge["a"]], nodes[edge["b"]]
            self.assertEqual(a["capture_point"], self.inputs[key]["entry"]["capture_point"])
            self.assertEqual(a["scope"], b["scope"])
            self.assertEqual((edge["protocol"], edge["protocol_basis"]), ("undecided", "undecided"))
            counts = Counter()
            sessions = set()
            for row in semantic_search.sessions(self.inputs[key]).values():
                endpoints = [row[s]["address"] for s in ("initiator", "responder")]
                if (
                    row["scope"] != a["scope"]
                    or row["transport"] != edge["transport"]
                    or set(endpoints) != {a["address"], b["address"]}
                ):
                    continue
                sessions.add(row["identity"])
                counts[endpoints[0]] += int(row["packets"]["initiator"])
                counts[endpoints[1]] += int(row["packets"]["responder"])
            self.assertEqual(edge["sessions"], len(sessions))
            self.assertEqual(
                edge["packets"], dict(a_to_b=counts[a["address"]], b_to_a=counts[b["address"]])
            )
            page = self.render(edge=edge["link"], page_size=1)
            actual = [s["link"] for s in page["sessions"]]
            while page["next_offset"] is not None:
                page = self.render(edge=edge["link"], page_size=1, offset=page["next_offset"])
                actual.extend(s["link"] for s in page["sessions"])
            self.assertEqual(
                actual, [dict(snapshot=self.pin, input=key, session=s) for s in sorted(sessions)]
            )
            for sid in sessions:
                self.assertNotIn((key, sid), found)
                found.add((key, sid))
        self.assertEqual(len(found), 2 * len(fixture.FLOWS))

    def test_filtered_link_keeps_exact_members_and_refuses_changed_projection(self):
        scoped = self.render(capture_point="alpha", time_ns=fixture.interval("normal"))
        (edge,) = scoped["edges"]
        (detail,) = self.render(edge=edge["link"])["sessions"]
        self.assertEqual(
            detail["link"]["session"], self.by_port[fixture.port("normal")]["identity"]
        )
        with self.assertRaisesRegex(Problem, "invalid_request"):
            self.render(edge=edge["link"], time_ns=fixture.interval("reused"))
        self.job("normal")
        with self.assertRaisesRegex(Problem, "projection_changed"):
            self.render(edge=edge["link"])

    def test_direction_requires_history_and_unanimity(self):
        def one(name):
            return self.render(capture_point="alpha", time_ns=fixture.interval(name))["edges"][0]

        names = ("normal", "simultaneous", "midstream", "late_syn")
        for name in names:
            self.assertEqual(one(name)["initiator_basis"], "first_observed_sender")
        for name in names[:2]:
            tcp = self.by_port[fixture.port(name)]["tcp"]
            self.assertEqual(tcp["syn_observed"], dict(initiator=True, responder=True))
            self.assertFalse(tcp["midstream"])
        self.assertTrue(self.by_port[fixture.port("midstream")]["tcp"]["midstream"])
        self.assertTrue(self.by_port[fixture.port("late_syn")]["tcp"]["late_syn_after_data"])
        for name in names:
            key = self.job(name)
            exported = self.workspace.repo.path / "results" / key / "export/session.pcapng"
            proof = self.workspace.native("pcap-history", "opening", exported, self.root / name)
            self.assertEqual(proof["simultaneous_open_candidate"], name == "simultaneous")
            self.assertEqual(
                proof["first_tcp"]["observed_syn_generation_boundary"], name in names[:2]
            )
            self.assertEqual(
                one(name)["initiator_basis"],
                "opening_syn" if name == "normal" else "first_observed_sender",
            )
        edges = {e["id"]: e for e in self.render(capture_point="alpha")["edges"]}
        mixed = edges[one("normal")["id"]]
        self.assertEqual(
            (mixed["sessions"], mixed["initiator_basis"]), (2, "first_observed_sender")
        )
        opposite = edges[one("forward")["id"]]
        self.assertEqual(
            (opposite["sessions"], opposite["initiator"], opposite["initiator_basis"]),
            (2, None, "unknown"),
        )

    def test_units_and_drilldown_to_transaction_evidence(self):
        self.assertEqual(self.render(protocol="modbus")["edges"], [])
        for name in ("nat_1", "nat_2"):
            self.job(name)
        view = self.render(protocol="modbus")
        self.assertEqual(view, self.render(protocol="modbus"))
        (edge,) = view["edges"]
        self.assertEqual((edge["protocol_basis"], edge["sessions"]), ("decoded", 2))
        (server,) = _by_address(view, fixture.NAT)
        services = server["services"]
        self.assertEqual({(s["port"], s["unit_id"]) for s in services}, {(502, 1), (502, 2)})
        self.assertEqual(len({s["id"] for s in services}), 2)
        for service in services:
            filtered = self.render(device=service["id"])
            self.assertEqual(filtered["edges"][0]["sessions"], 1)
            self.assertEqual(_by_address(filtered, fixture.NAT)[0]["services"], [service])
        page = self.render(edge=edge["link"])
        self.assertEqual(len(page["sessions"]), 2)
        for detail in page["sessions"]:
            link = detail["link"]
            selector = dict(input=link["input"], sessions=[link["session"]])
            expected = self.call("search-transactions", dict(snapshot=self.pin, selector=selector))
            rows = self.render(edge=edge["link"], link=link)["rows"]
            self.assertEqual(rows, expected["rows"])
            (item,) = rows
            args = dict(
                snapshot=self.pin,
                link=link,
                analysis_key=item["analysis_key"],
                bundle_sha256=item["bundle_sha256"],
                references=[item["value_reference"]],
                bases=["source_records", "reproduced_derivation"],
            )
            results = self.call("evidence", args)["results"]
            self.assertTrue(results)
            self.assertEqual({r["outcome"] for r in results}, {"verified"})
            with self.assertRaisesRegex(Problem, "snapshot_mismatch"):
                self.call("evidence", dict(args, analysis_key="0" * 64))
            with self.assertRaisesRegex(Problem, "snapshot_mismatch"):
                self.render(edge=edge["link"], link=dict(link, snapshot="0" * 64))
        with self.assertRaisesRegex(Problem, "snapshot_mismatch"):
            self.render(edge=dict(edge["link"], snapshot="0" * 64))

    def test_single_vlan_filter_matches_the_same_stack_as_search(self):
        single = next(fixture._packets("udp", *fixture.FLOWS["udp"]))
        stacked = single[:16] + pack("!HH", 0x8100, 20) + single[16:]
        (self.root / "tags.pcap").write_bytes(build.pcap([single, stacked], lambda i: (i, 0)))
        ws = Workspace(self.root / "tags", self.root, binary().parent, max_bytes=224 << 20)
        ws.call("import", dict(path="tags.pcap", capture_point="lab"))
        request = dict(snapshot=ws.call("refresh", {})["snapshot"])
        all_tags = ws.call("topology", request)
        self.assertCountEqual(
            [n["scope"]["vlans"] for n in all_tags["nodes"]], [[10], [10], [10, 20], [10, 20]]
        )
        filtered = ws.call("topology", dict(request, vlan=10))
        self.assertEqual([n["scope"]["vlans"] for n in filtered["nodes"]], [[10], [10]])
        with self.assertRaisesRegex(Problem, "invalid_request"):
            self.render(vlan=4096)

    def test_operator_intervals_and_filters(self):
        self.assertEqual(len(self.render(protocol="udp")["edges"]), 2)
        scope = self.by_port[fixture.port("other_vlan")]["scope"]
        vlan = self.render(vlan=20, capture_point="alpha")
        scoped = self.render(scope=scope, capture_point="alpha")
        self.assertEqual([e["id"] for e in vlan["edges"]], [e["id"] for e in scoped["edges"]])
        self.assertEqual(vlan["nodes"], scoped["nodes"])
        self.assertEqual(len(vlan["edges"]), 1)
        self.assertEqual({n["address"] for n in vlan["nodes"]}, {fixture.NAT, fixture.CLIENT})
        reused = _by_address(self.render(capture_point="alpha"), "192.0.2.3")[0]
        label = dict(endpoint=reused["id"], name="Panel", roles=["display"], aliases=["P1"])
        endpoints = [reused["id"], vlan["nodes"][0]["id"]]
        assets = []
        for name in ("normal", "reused"):
            start, end = fixture.interval(name)
            assets.append(
                dict(
                    id=digest(name),
                    name=name,
                    roles=[],
                    aliases=[],
                    endpoints=endpoints,
                    valid_from_ns=start,
                    valid_until_ns=end,
                )
            )
        doc = dict(labels=[label], assets=assets)
        for asset in assets:
            args = dict(
                device=asset["id"], annotations=doc, time_ns=fixture.interval(asset["name"])
            )
            view = self.render(**args)
            self.assertEqual(self.render(**args), view)
            self.assertEqual(len(view["edges"]), 1)
            self.assertEqual(
                [n for n in view["nodes"] if n["kind"] == "asset_candidate"],
                [dict(asset, kind="asset_candidate")],
            )
            (wire,) = _by_address(view, reused["address"])
            self.assertEqual(wire["id"], reused["id"])
            self.assertEqual(wire["label"]["aliases"], ["P1"])
        self.assertEqual(
            self.render(
                annotations=doc, device=assets[0]["id"], time_ns=fixture.interval("reused")
            )["edges"],
            [],
        )
        for bad in (
            dict(time_ns=["9", "9"]),
            dict(vlan=True),
            dict(scope={}),
            dict(protocol="502"),
            dict(list_unknown=1),
        ):
            with self.assertRaisesRegex(Problem, "invalid_request"):
                self.render(**bad)

    def test_quality_unknown_interval_has_exact_bounds_and_scope(self):
        point = self.keys["alpha"]
        interval = fixture.interval("udp")
        scope = self.by_port[fixture.port("normal")]["scope"]
        row = dict(
            reason="chain_gap",
            packet_scope=scope,
            bin_start_ns=interval[0],
            quantity="extent_unknown",
        )
        quality = {point: dict(receipt=dict(bin_ns=1000000000), rows=[row])}
        view = self.render(time_ns=interval, quality=quality)
        absent = [n for n in view["nodes"] if n["coverage"] != "observed"]
        self.assertTrue(absent)
        for node in absent:
            self.assertEqual(node["capture_point"], "alpha")
            self.assertEqual(node["scope"], scope)
            self.assertEqual(node["coverage"], "not observed, coverage unknown")
        self.assertNotIn(b"disconnected", canonical(view))
        before = fixture.interval("reverse")
        self.assertEqual(before[1], interval[0])
        self.assertEqual(self.render(time_ns=before, quality=quality), self.render(time_ns=before))
        self.assertEqual(
            self.render(time_ns=[interval[1], str(int(interval[1]) + 1)], quality=quality)["nodes"],
            [],
        )

    def test_missing_member_and_unknown_time_from_real_indexes(self):
        source = self.root / "source"
        source.mkdir()
        raw = (fixture.ROOT / "1.pcap").read_bytes()
        (source / "1.pcap").write_bytes(raw)
        (source / "gap.json").write_text(json.dumps(declaration("gap", [raw, b""])))
        packet = next(fixture._packets("udp", *fixture.FLOWS["udp"]))
        block = build.pcapng_section_header() + build.pcapng_block(1, pack("<HHI", 1, 0, 65535))
        (source / "untimed.pcapng").write_bytes(
            block + build.pcapng_block(3, pack("<I", len(packet)) + packet)
        )
        ws = Workspace(
            self.root / "gap",
            source,
            binary("pcap-history").parent,
            max_bytes=198 << 20,
        )
        gap = ws.call("import", dict(path="gap.json", gaps=[2]))["input"]
        lone = ws.call("import", dict(path="untimed.pcapng", capture_point="untimed"))["input"]
        pin = ws.call("refresh", {})["snapshot"]
        snap, inputs = ws.repo.open_snapshot(ws.repo.load(), pin)
        overlay = quality_frames.build(inputs[gap])
        self.assertIn("chain_gap", {r["reason"] for r in overlay["rows"]})
        g = graph.Graph(snap, inputs, quality={gap: overlay})
        view = g.render(dict(snapshot=pin, time_ns=["0", "1"], list_unknown=True))
        self.assertFalse(view["edges"])
        self.assertTrue(view["nodes"])
        self.assertEqual({n["coverage"] for n in view["nodes"]}, {"not observed, coverage unknown"})
        self.assertEqual(view["unknown_time"], 1)
        self.assertEqual(view["sessions"][0]["link"]["input"], lone)
        self.assertEqual(len(g.render(dict(snapshot=pin, capture_point="untimed"))["edges"]), 1)


class SyntheticCatalog(unittest.TestCase):
    """Four inputs each have 1,250 nodes in a ring and 12,500 ledger summaries."""

    @staticmethod
    def catalog(data):
        scope = dict(section=0, interface=7, link_interface=None, vlans=[10], tunnel_path=[])
        peer = [dict(address=f"10.0.{i // 256}.{i % 256}", port=502) for i in range(1250)]
        fields = dict(
            scope=scope,
            transport="tcp",
            first_timestamp_ns="0",
            last_timestamp_ns="1",
            packets_without_timestamp="0",
            packets=dict(initiator="2", responder="1"),
        )
        return {
            digest([data["entry"]["epoch"], i, k]): dict(
                fields, initiator=p, responder=peer[(i + 1) % len(peer)]
            )
            for i, p in enumerate(peer)
            for k in range(5 if i % 2 else 15)
        }

    def test_large_top_n_and_bounds(self):
        entries = [
            dict(capture_point=f"sensor-{i}", epoch=digest(i), revision="1") for i in range(4)
        ]
        snapshot = dict(inputs=entries)
        inputs = {digest(e): dict(entry=e) for e in entries}
        g = graph.Graph(snapshot, inputs)
        request = dict(snapshot=digest(snapshot), **graph.MAXIMUM)
        with patch.object(semantic_search, "sessions", self.catalog):
            view = g.render(request)
            reverse = graph.Graph(snapshot, dict(reversed(inputs.items())))
            self.assertEqual(reverse.render(request), view)
            for field, value in graph.MAXIMUM.items():
                with self.assertRaises(Problem) as bad:
                    g.render(dict(request, **{field: value + 1}))
                self.assertEqual(bad.exception.artifact, field)
        edges = view["edges"]
        self.assertLessEqual(len(edges), graph.MAXIMUM["max_edges"])
        self.assertGreaterEqual(len(edges), graph.MAXIMUM["max_nodes"] // 2)
        self.assertEqual(len(view["nodes"]), graph.MAXIMUM["max_nodes"])
        self.assertEqual([e["sessions"] for e in edges], [15] * len(edges))
        self.assertEqual([e["id"] for e in edges], sorted(e["id"] for e in edges))
        self.assertEqual(
            view["overflow"],
            dict(
                nodes=5000 - len(view["nodes"]),
                edges=5000 - len(edges),
                sessions=50000 - 15 * len(edges),
            ),
        )
