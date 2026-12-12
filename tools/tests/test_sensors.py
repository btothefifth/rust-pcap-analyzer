"""Offline sensor comparison against independent native chain receipts."""

import hashlib
import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import fixture_builder as fixture
from scripts.make_rotated_fixtures import sized
from scripts.make_semantic_fixtures import adu, handshake, tcp
from tools.desktop.investigation import archive, case_reader, casefile, retention, sensors
from tools.desktop.investigation import sensor_groups as groups
from tools.desktop.investigation.common import Problem, canonical, digest
from tools.desktop.workspace import Workspace
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.native import binary


def packets():
    request = adu(bytes.fromhex("0300090001"))
    response = adu(bytes.fromhex("03021234"))
    return handshake(502) + [
        tcp(request, 1001, 5001, 24),
        tcp(response, 5001, 1001 + len(request), 24, reverse=True),
        tcp(b"", 1013, 5012, 16),
    ]


def clock(point):
    row = dict(
        start_ns="0",
        end_ns="9999999999",
        offset_ns="0" if point == "A" else "-100",
        uncertainty_ns="2",
        basis="operator synthetic fixture",
    )
    return dict(schema=groups.CLOCK, capture_point=point, reference="A", intervals=[row])


class Sensors(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.src = root / "input"
        self.src.mkdir()
        self.ws = Workspace(root / "ws", self.src, binary().parent, max_bytes=512 << 20)
        self.call = self.ws.call

    def sensor(self, name, frames, *, extra=0, skip=(), gap=False, untimed=False):
        folder = self.src / name
        folder.mkdir()

        def capture(indices):
            return fixture.pcap(
                [frames[i] for i in indices],
                lambda j: (1, indices[j] * 1000 + (0 if name == "A" else 100 + extra)),
                nanos=True,
            )

        parts = [capture([i for i in range(len(frames)) if i not in skip])]
        if gap:
            parts = [capture(range(4)), None, capture([5])]
        if untimed:
            parts = [
                fixture.pcapng_section_header()
                + fixture.pcapng_block(1, struct.pack("<HHI", 1, 0, 65535))
                + fixture.pcapng_block(3, struct.pack("<I", len(frames[0])) + frames[0])
            ]
        chain = dict(
            schema="pcap-evidence.capture-chain.v1",
            header=dict(
                capture_point=name,
                epoch=digest(name),
                interfaces=[dict(id=7, link_type=1, name=None)],
            ),
            members=[],
        )
        for n, raw in enumerate(parts, 1):
            if raw:
                (folder / f"{n}.pcap").write_bytes(raw)
            expected = hashlib.sha256(raw or b"missing").digest()
            member = b"pcap-evidence.capture-chain.member.v1\0" + struct.pack("<I", n)
            member += sized(b"local") + sized(name.encode()) + sized(str(n).encode())
            member += b"\1" + expected + struct.pack("<IIII", 1, 0, 0, 7)
            chain["members"].append(
                dict(
                    sequence=n,
                    object=dict(store="local", key=name, version=str(n)),
                    expected_sha256=expected.hex(),
                    sha256=hashlib.sha256(member).hexdigest(),
                    mappings=[dict(section=0, interface=0, logical=7)],
                )
            )
        header = (
            b"pcap-evidence.capture-chain.header.v1\0"
            + sized(name.encode())
            + bytes.fromhex(digest(name))
            + struct.pack("<IIIB", 1, 7, 1, 0)
        )
        chain["header"]["sha256"] = hashlib.sha256(header).hexdigest()
        (folder / "chain.json").write_bytes(canonical(chain))
        return self.call("import", dict(path=f"{name}/chain.json", gaps=[2] if gap else []))[
            "input"
        ]

    def pair(self, other=None, first=None, **options):
        a = self.sensor("A", first or packets())
        b = self.sensor("B", other or packets(), **options)
        pin = self.call("refresh", {})["snapshot"]
        self.request = dict(
            snapshot=pin,
            clocks=[clock("A"), clock("B")],
            profile=dict(
                schema=groups.PROFILE,
                inputs=[a, b],
                reference="A",
                window_ns="0",
                candidates=8,
                basis="transport_segment",
                scope_equivalences=[],
            ),
        )

    def compare(self, basis="transport_segment", **options):
        request = dict(self.request, profile=dict(self.request["profile"], basis=basis))
        return self.call("correlate-sensors", request | options)

    def test_comparison_and_cases(self):
        self.pair()
        by_basis = {}
        for basis, count in dict(
            session=1, ip_packet_exact=6, transport_segment=6, transaction=1
        ).items():
            result = self.compare(basis)
            self.assertEqual([g["status"] for g in result["groups"]], ["candidate"] * count)
            self.assertEqual(result, self.compare(basis))
            group = result["groups"][0]
            a, b = group["members"]
            self.assertNotEqual(a["origin"]["record_sha256"], b["origin"]["record_sha256"])
            self.assertNotEqual(a["origin"]["receipt_sha256"], b["origin"]["receipt_sha256"])
            self.assertEqual(group["order"], "order_unknown")
            self.assertEqual(a["normalized"], b["normalized"])
            self.check_schema(result)
            by_basis[basis] = result
        result = by_basis["transaction"]
        group = result["groups"][0]
        a, b = group["members"]
        version = result["version"]
        choice = dict(link=a["link"], correlation=dict(version=version, group=group["id"]))
        case = self.call(
            "case-export",
            dict(snapshot=result["snapshot"], selections=[choice], include_raw_bytes=True),
        )
        raw = (self.ws.repo.path.parent / case["file"]).read_bytes()
        _, manifest, files = casefile.unpack(raw)
        kinds = {
            r["kind"] for r in retention.record(self.ws.repo.path, case["pin"])["dependencies"]
        }
        self.assertTrue({"correlation_result", "correlation_profile", "clock_model"} <= kinds)
        self.assertEqual(
            self.call("delete-sensor-correlation", dict(version=version))["outcome"],
            "retained_pinned_by_case",
        )
        self.assertEqual(self.call("sensor-correlation", dict(version=version)), result)
        self.assertEqual(
            self.call(
                "case-verify", dict(pin=case["pin"], manifest_sha256=case["manifest_sha256"])
            )["workspace"]["outcome"],
            "available",
        )
        sha = digest(clock("B"))
        del files["findings/0/attachments/" + sha]
        broken = archive.decode(raw)
        del broken["findings/0/attachments/" + sha]
        with self.assertRaisesRegex(Problem, "closure_claim_unsupported"):
            case_reader.verify(archive.encode(broken))
        _, altered = casefile.encode(manifest, files)
        with self.assertRaisesRegex(Problem, "closure_claim_unsupported") as failure:
            case_reader.verify(altered)
        self.assertEqual(failure.exception.details["categories"], ["correlation"])

    def check_schema(self, doc):
        name = doc["schema"].removeprefix("pcap-evidence.")
        schema = ROOT / "docs/schemas" / (name + ".schema.json")
        self.assertEqual(Validator(json.loads(schema.read_bytes())).errors(doc), [])

    def test_duplicate_and_cap(self):
        frames = packets()
        self.pair(frames + [frames[-1]])
        self.request["profile"]["window_ns"] = "1000"
        g = self.compare()["groups"][-1]
        self.assertEqual((g["status"], g["counts"]), ("ambiguous", {"A": 1, "B": 2}))
        self.request["profile"]["candidates"] = 1
        cut = self.compare()["groups"][-1]
        self.assertEqual((cut["status"], cut["more"]), ("candidates_exceed_budget", True))
        self.assertEqual(cut["members"], g["members"][:2])

    def test_payload_disagreement(self):
        b = packets()
        b[4] = tcp(adu(bytes.fromhex("03021235")), 5001, 1013, 24, reverse=True)
        self.pair(b)
        for basis in ("transaction", "transport_segment"):
            result = self.compare(basis)
            self.assertEqual([g["status"] for g in result["groups"]].count("contradictory"), 1)

    def test_covered(self):
        self.pair(skip=[4])
        self.visibility("not_observed_in_covered_interval")

    def test_missing_member(self):
        self.pair(gap=True)
        self.visibility("interval_not_covered")

    def visibility(self, expected):
        for basis in ("transport_segment", "transaction"):
            result = self.compare(basis)
            missing = [g for g in result["groups"] if g["status"] == "partial_visibility"]
            self.assertTrue(missing, basis)
            self.assertEqual(missing[0]["visibility"], expected)
            if basis == "transaction":
                a, b = missing[0]["members"]
                self.assertEqual(a["pairing"]["status"], "paired")
                self.assertEqual(b["pairing"]["reason"], "response_not_observed")

    def test_clocks_and_budgets(self):
        self.pair(other=packets()[:1], first=packets()[:1], extra=4)
        result = self.compare()
        self.assertEqual(result["groups"][0]["status"], "candidate")
        self.request["clocks"][1]["intervals"][0]["uncertainty_ns"] = "1"
        decoy = self.compare()
        self.assertEqual([g["status"] for g in decoy["groups"]], ["no_candidate"] * 2)
        self.assertNotEqual(result["version"], decoy["version"])
        unaligned = self.compare(clocks=[clock("A")])["groups"][0]
        self.assertEqual(unaligned["status"], "clock_unknown")
        self.assertTrue(all(m["normalized"] is None for m in unaligned["members"]))
        self.request["profile"]["window_ns"] = "2"
        result = self.compare()
        limits = dict(
            groups=1,
            window_ns=2,
            state_bytes=result["state_bytes"],
            output_bytes=len(canonical(result)),
            comparisons=result["comparisons"],
        )
        self.assertEqual(self.compare(limits=limits), result)
        for field, n in limits.items():
            with self.assertRaisesRegex(Problem, "correlation_limit") as failure:
                self.compare(limits={field: n - 1})
            self.assertEqual(failure.exception.artifact, field)
        with self.assertRaises(Problem):
            self.compare(snapshot=1)

    def test_untimed(self):
        self.pair(untimed=True, first=packets()[:1])
        group = self.compare()["groups"][0]
        self.assertEqual(group["status"], "time_unresolved")
        self.assertEqual(len(group["members"]), 2)

    def test_boundary_and_half_open_interval(self):
        model = clock("A")
        first = model["intervals"][0]
        first["end_ns"] = "100"
        for n, status in ((99, None), (100, "clock_unknown")):
            self.assertEqual(groups.normalize(model, [dict(timestamp_ns=str(n))])[1], status)
        model["intervals"].append(dict(first, start_ns="100", end_ns="200"))
        interval, _ = groups.normalize(model, [dict(timestamp_ns="100")])
        self.assertEqual(interval["intervals"], [1])
        for kind in ("informational", "reconstruction-limiting", "pairing-limiting"):
            for basis in groups.BASES:
                row = dict(
                    scope="session",
                    session="x",
                    metric="coverage.boundary",
                    reason="cut",
                    kind=kind,
                    bin_start_ns=None,
                )
                actual = groups.visibility(
                    dict(extent=(0, 200), rows=[row]), basis, {}, ["x"], interval, model, 0
                )
                limited = kind == "reconstruction-limiting" or (
                    kind == "pairing-limiting" and basis == "transaction"
                )
                self.assertEqual(
                    actual,
                    "interval_not_covered" if limited else "not_observed_in_covered_interval",
                )

    def test_vlan_requires_exact_equivalence(self):
        packet = packets()[0]
        tagged = packet[:12] + bytes.fromhex("8100000a") + packet[12:]
        self.pair(first=[packet], other=[tagged])
        rows = self.compare()["groups"]
        self.assertEqual([r["status"] for r in rows], ["no_candidate"] * 2)
        self.request["profile"]["scope_equivalences"] = [
            {m["capture_point"]: m["scope"] for r in rows for m in r["members"]}
        ]
        self.assertEqual(self.compare()["groups"][0]["status"], "candidate")

    def test_no_address_translation_or_tuple_reuse(self):
        def datagram(host, payload=b"test"):
            client = bytes([192, 0, 2, host])
            server = bytes([192, 0, 2, 9])
            udp = fixture.udp(payload, client, server, 1200, 1201)
            return fixture.ethernet(fixture.ipv4(udp, 17, client, server))

        self.pair(
            first=[datagram(1), datagram(2), datagram(4)],
            other=[datagram(4, b"longer"), datagram(3), datagram(3)],
        )
        for basis in ("session", "transport_segment", "ip_packet_exact"):
            rows = self.compare(basis)["groups"]
            self.assertEqual(len(rows), 5 if basis == "session" else 6)
            self.assertTrue(all(g["status"] == "no_candidate" for g in rows))

    def test_routed_header_difference(self):
        packet = packets()[0]
        changed = bytearray(packet)
        changed[22] -= 1
        changed[24:26] = bytes(2)
        changed[24:26] = struct.pack(">H", fixture.internet_checksum(changed[14:34]))
        self.pair(first=[packet], other=[changed])
        self.assertEqual(self.compare()["groups"][0]["status"], "candidate")
        self.assertEqual(self.compare("ip_packet_exact")["groups"][0]["status"], "contradictory")

    def test_limit_and_samples(self):
        with patch.object(groups.time, "monotonic_ns", side_effect=[0, 1000000, 1000001]):
            budget = groups.Budget({"time_ms": 1}, self.ws.native.flag)
            budget.check()
            with self.assertRaisesRegex(Problem, "correlation_limit"):
                budget.check()
        for name in ("clock-model", "correlation-profile", "sensor-correlation"):
            path = ROOT / "tools/tests/fixtures/schema_samples" / (name + ".v1.json")
            self.check_schema(json.loads(path.read_bytes()))

    def test_cancel_and_tamper(self):
        self.pair()
        original = sensors.seal

        def cancel(path, result):
            original(path, result)
            self.assertTrue(path.is_file())
            self.assertTrue(self.call("cancel", {})["requested"])

        with (
            patch.object(sensors, "seal", side_effect=cancel),
            self.assertRaisesRegex(Problem, "import_cancelled"),
        ):
            self.compare()
        folder = self.ws.repo.path / "correlations"
        self.assertEqual(list(folder.iterdir()), [])
        path = next(self.ws.repo.path.glob("work/*/sources/1.pcap"))
        data = path.read_bytes()
        path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        with self.assertRaisesRegex(Problem, "identity_mismatch") as issue:
            self.compare()
        self.assertEqual(issue.exception.artifact, "sensor_record")
        self.assertEqual(list(folder.iterdir()), [])
