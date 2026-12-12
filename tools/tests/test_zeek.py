"""Inventory, saved comparisons and real workspace evidence without running Zeek."""

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import fixture_builder as build
from tools import compare_zeek as z
from tools.desktop.investigation.common import canonical, digest, read
from tools.desktop.workspace import Workspace
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.native import binary

LOGS = z.EXAMPLE.parent.parent / "zeek"
FIXTURE = ROOT / "fixtures/semantics/modbus_fc23_split.pcap"


def validate(document):
    name = document["schema"].removeprefix("pcap-evidence.")
    errors = Validator(read(ROOT / f"docs/schemas/{name}.schema.json")).errors(document)
    if errors:
        raise AssertionError(errors)


class Zeek(unittest.TestCase):
    def setUp(self):
        self.contract = read(z.EXAMPLE)
        self.projection = read(z.EXAMPLE.with_name("zeek-projection.v1.json"))
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def saved(self, conn=None, modbus=None):
        manifest = read(LOGS / "run.json")
        for name, records in (("conn", conn), ("modbus", modbus)):
            path = name + ".ndjson"
            raw = (
                (LOGS / path).read_bytes()
                if records is None
                else b"".join(canonical(o) + b"\n" for o in records)
            )
            (self.folder / path).write_bytes(raw)
            manifest["files"][name] = hashlib.sha256(raw).hexdigest()
        (self.folder / "run.json").write_bytes(canonical(manifest))
        return z.compare(self.projection, self.folder, self.contract)

    def test_examples_and_contract(self):
        for doc in (self.contract, self.projection):
            validate(doc)
        self.assertEqual(
            digest(self.contract),
            "9a4e7c5120335c68967b404abe6777fae2944ad6b1696e3dd6b30c6d0aa98e81",
        )
        report = self.saved()
        validate(report)
        self.assertEqual(report, read(z.EXAMPLE.with_name("zeek-comparison.v1.json")))
        self.assertEqual(report["counts"], dict(agreement=2))
        self.assertFalse(report["deployment_qualified"])
        self.assertEqual(report["checksum_mode"], "ignore_-C")
        for field in self.contract["fields"]:
            for category in ("exact", "derivable", "other"):
                fields = dict(self.contract["fields"])
                fields[field] = dict(fields[field], category=category)
                with self.assertRaises(ValueError):
                    z.validate(dict(self.contract, fields=fields))
        for fields in ({}, dict(self.contract["fields"], unknown={})):
            with self.assertRaises(ValueError):
                z.validate(dict(self.contract, fields=fields))

    def test_scoped_correlation_never_guesses(self):
        c = self.projection["conn"][0]
        saved = read(LOGS / "conn.ndjson")
        late = dict(
            c,
            uid=digest("late"),
            first_timestamp_ns="1700000001000000000",
            last_timestamp_ns="1700000002000000000",
        )
        other = dict(c, uid=digest("sensor"), capture_point="other")
        for key, value in (("vlans", [20]), ("tunnel_path", ["example"])):
            scoped = dict(c, uid=digest(key), scope={**c["scope"], key: value})
            self.projection["conn"] = [c, scoped, late, other]
            report = self.saved()
            self.assertEqual(report["rows"][0]["candidates"], [c["uid"]])
            partial = dict(saved["scope"])
            partial.pop(key)
            report = self.saved(conn=[dict(saved, scope=partial)])
            self.assertEqual(report["rows"][0]["candidates"], [c["uid"], scoped["uid"]])
            self.assertEqual(report["rows"][0]["status"], "ambiguous")
            self.assertEqual(report["rows"][1]["status"], "unresolved_parent")
        self.projection["conn"] = [c]
        report = self.saved(conn=[dict(saved, scope={})])
        self.assertEqual(report["rows"][0]["status"], "insufficient_scope_or_time")
        report = self.saved(conn=[saved, dict(saved, uid="collision")])
        self.assertEqual(report["counts"]["ambiguous"], 2)

    def test_differences_missing_and_wrong_checksum_mode(self):
        conn = read(LOGS / "conn.ndjson")
        conn.pop("resp_pkts")
        report = self.saved([dict(conn, orig_pkts=7)], [])
        self.assertEqual(report["counts"], dict(disagreement=1, missing_saved=1))
        diff = report["rows"][0]["differences"]
        self.assertEqual([d["reason"] for d in diff], ["different_value", "missing_field"])
        report = self.saved(modbus=[dict(read(LOGS / "modbus.ndjson"), trans_id=44)])
        self.assertEqual(report["counts"]["missing_native"], 1)
        changed = dict(
            self.contract,
            configuration=dict(self.contract["configuration"], checksum_mode="validate"),
        )
        with self.assertRaisesRegex(ValueError, "configuration"):
            z.saved(LOGS, changed)
        with self.assertRaisesRegex(ValueError, "unknown log field"):
            self.saved([dict(conn, unknown=True)])
        with patch.object(z, "MAX_ROWS", 1), self.assertRaisesRegex(ValueError, "input limit"):
            z.saved(LOGS, self.contract)
        with (
            patch.object(z, "MAX_PAIRS", 0),
            self.assertRaisesRegex(ValueError, "comparison limit"),
        ):
            self.saved()
        with self.assertRaisesRegex(ValueError, "log digest"):
            (self.folder / "conn.ndjson").write_bytes(b"")
            z.saved(self.folder, self.contract)

    def test_native_projection_links_and_cli(self):
        ws = Workspace(self.folder, FIXTURE.parent, binary().parent)
        ws.call("import", dict(path=FIXTURE.name, capture_point="local"))
        pin = ws.call("refresh", {})["snapshot"]
        pending = z.project(ws.repo, pin, self.contract)
        self.assertEqual(pending["conn"][0]["registers"], "pending")
        self.assertEqual(z.compare(pending, LOGS, self.contract)["counts"]["coverage_unknown"], 1)
        ws.call("search-transactions", dict(snapshot=pin, mode="complete", include_quality=False))
        with patch("socket.socket.connect", side_effect=AssertionError):
            actual = z.project(ws.repo, pin, self.contract)
        validate(actual)
        (join,) = self.contract["joins"]
        self.assertEqual([join["left"], join["right"]], ["conn.uid", "modbus.uid"])
        (conn,) = actual["conn"]
        (item,) = actual["modbus"]
        self.assertEqual(item["uid"], conn["uid"])
        self.assertNotEqual(item["uid"], read(LOGS / "conn.ndjson")["uid"])
        self.assertEqual(item["function"], 23)
        self.assertEqual(conn["community_id"], self.projection["conn"][0]["community_id"])
        result = ws.call("open-job", dict(snapshot=pin, key=item["analysis_key"]))
        self.assertIn(item["request_reference"], json.dumps(result["bundles"]))
        cmd = [
            sys.executable,
            "-B",
            "-m",
            "tools.compare_zeek",
            "--workspace",
            str(self.folder),
            "--snapshot",
            pin,
            "--saved",
            str(LOGS),
        ]
        raw = subprocess.run(cmd, cwd=ROOT, check=True, stdout=subprocess.PIPE, timeout=15).stdout
        self.assertEqual(json.loads(raw), z.compare(actual, LOGS, self.contract))
        self.assertEqual(json.loads(raw)["counts"], dict(agreement=2))

    def test_udp_and_bad_checksum_do_not_imply_missed_bytes(self):
        a, b = bytes([192, 0, 2, 1]), bytes([192, 0, 2, 2])
        datagram = bytearray(build.udp(b"test", a, b, 1000, 2000))
        datagram[-1] ^= 1
        frame = build.ethernet(build.ipv4(bytes(datagram), 17, a, b))
        (self.folder / "bad.pcap").write_bytes(build.pcap([frame], lambda i: (10, 0)))
        ws = Workspace(self.folder / "store", self.folder, binary().parent)
        ws.call("import", dict(path="bad.pcap", capture_point="local"))
        pin = ws.call("refresh", {})["snapshot"]
        row = z.project(ws.repo, pin, self.contract)["conn"][0]
        self.assertEqual(row["proto"], "udp")
        self.assertNotIn("missed_bytes", row)
        self.assertEqual(self.contract["fields"]["conn.missed_bytes"]["category"], "different")
