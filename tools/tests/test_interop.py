"""Offline saved metadata, receipt pivots and typed evidence round trips."""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tools import arkime, zeek_scope
from tools.desktop.investigation import interop, interop_export
from tools.desktop.investigation.common import Problem, canonical
from tools.desktop.workspace import Workspace
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.native import binary

FIXTURES = ROOT / "tools/tests/fixtures/interop"


def validate(case, doc):
    name = doc["schema"].removeprefix("pcap-evidence.")
    schema = ROOT / "docs/schemas" / (name + ".schema.json")
    case.assertEqual(Validator(json.loads(schema.read_bytes())).errors(doc), [])


class Interop(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.src = self.root / "inputs"
        shutil.copytree(FIXTURES, self.src)
        shutil.copytree(ROOT / "fixtures/rotated/modbus", self.src / "chain")
        self.ws = Workspace(self.root / "ws", self.src, binary().parent, max_bytes=512 << 20)
        self.call = self.ws.call
        self.key = self.call("import", dict(path="chain/chain.json"))["input"]
        self.old = self.call("refresh", {})["snapshot"]
        self.second = self.call("import", dict(path="chain/1.pcap", capture_point="second"))[
            "input"
        ]
        self.pin = self.call("refresh", {})["snapshot"]
        self.mapping = json.loads((self.src / "map.json").read_bytes())
        self.args = dict(
            snapshot=self.pin,
            path="conn.ndjson",
            system="zeek",
            version="1",
            log="conn",
            sensor_map=self.mapping,
        )

    def ingest(self, **kwargs):
        return self.call("import-observations", self.args | kwargs)["observations"][0]

    def row(self, **changes):
        data = json.loads((FIXTURES / "conn.ndjson").read_bytes(), parse_float=str)
        for key, value in changes.items():
            if value is None:
                del data[key]
            else:
                data[key] = value
        (self.src / "conn.ndjson").write_bytes(canonical(data))
        return self.ingest()

    def resolve(self, token, **changes):
        return self.call("resolve-evidence-link", dict(snapshot=self.pin, link=token) | changes)

    def export(self, fmt="json", **request):
        receipt = self.call("evidence-export", dict(snapshot=self.pin, format=fmt, **request))
        return self.call("read-evidence-export", dict(sha256=receipt["sha256"], format=fmt))

    def test_external_claims_and_decoys(self):
        hit = self.ingest()
        self.assertEqual(hit["status"], "linked")
        self.assertEqual(hit["basis"]["first_timestamp_ns"], "1700000000003000120")
        self.assertEqual(hit["basis"]["raw_time"]["ts"], "1700000000.003000120")
        self.assertEqual(hit["excluded"]["scope_mismatch"], 1)
        self.assertEqual(hit["excluded"]["time_mismatch"], 1)
        self.assertEqual(hit["candidates"][0]["input"], self.key)
        self.assertIn("capture_point_mismatch", hit["excluded"])
        ambiguous = self.row(vlans=None)
        self.assertEqual(ambiguous["status"], "ambiguous")
        self.assertEqual(len(ambiguous["candidates"]), 2)
        self.assertEqual(self.row(community_id="another")["reason"], "community_id_disagrees")
        self.assertEqual(self.row(ts="1800000000.000000")["reason"], "capture_not_imported")
        self.assertEqual(self.row(packets_retained=False)["reason"], "packets_not_retained")
        self.assertEqual(self.ingest(version="2")["status"], "unsupported")
        unknown = self.row(sensor="unmapped")
        self.assertEqual((unknown["reason"], unknown["candidates"]), ("sensor_unmapped", []))
        self.assertEqual(
            {r["input"] for r in unknown["unscoped_suggestions"]}, {self.key, self.second}
        )
        self.assertTrue(all("link" not in r for r in unknown["unscoped_suggestions"]))
        self.mapping["bindings"]["tap"]["capture_point"] = "second"
        self.row()
        self.assertEqual(self.ingest(snapshot=self.old)["reason"], "outside_snapshot")
        other = self.ingest()["candidates"][0]["link"]
        self.assertEqual(self.resolve(other)["entry"]["capture_point"], "second")

    def test_arkime(self):
        item = self.ingest(path="arkime.json", system="arkime", version="7", log="sessions")
        self.assertEqual(item["status"], "linked")
        self.assertEqual(item["candidates"][0]["count"], "count_differs")
        self.assertEqual(
            item["fields"]["vendor.note"], dict(value="retained verbatim", status="unsupported")
        )
        self.assertEqual(item["basis"]["precision_ns"], "1000000")
        self.assertEqual(
            item["candidates"][0]["session"], self.ingest()["candidates"][0]["session"]
        )
        row = json.loads((self.src / "arkime.json").read_bytes())["data"][0]
        row["source"] = dict(ip=row.pop("source.ip"), port=row.pop("source.port"))
        self.assertEqual(next(arkime.records([row]))["source.port"], 41000)

    def test_scope_components(self):
        data = self.ingest()["basis"]
        for name, value in (("interface", 7), ("vlans", [20]), ("tunnel_path", ["vxlan:12"])):
            a = dict(data, scope={name: value})
            b = dict(data, scope={name: [] if value != [] else ["other"]})
            self.assertEqual(zeek_scope.mismatch(a, b, 0), "scope_mismatch")
            self.assertIsNone(zeek_scope.mismatch(a, dict(b, scope={}), 0))

    def test_exports_and_links_do_not_need_search(self):
        token = self.ingest()["candidates"][0]["link"]
        link = {k: token[k] for k in ("snapshot", "input", "session")}
        self.call("run-job", dict(snapshot=self.pin, link=link))
        selection = dict(input=self.key, sessions=[token["session"]])
        before = self.export(**selection)
        self.assertEqual({r["kind"] for r in before["rows"]}, set(interop_export.KINDS))
        self.assertFalse(before["case_dependency_closure"])
        self.assertFalse(before["third_party_equivalence"])
        row = self.ingest(log="modbus", path="modbus.ndjson")
        self.assertEqual(row["fields"]["func"]["status"], "unsupported")
        self.assertEqual(row["status"], "linked")
        self.assertEqual(canonical(before), canonical(self.export("ndjson", **selection)))
        self.assertNotIn(b"external function label", canonical(before))
        tx = next(r for r in before["rows"] if r["kind"] == "transaction")
        self.assertEqual(tx["record"], self.resolve(tx["link"])["value"])
        self.assertEqual(
            tx["record"]["value_reference"], self.resolve(tx["value_link"])["value"]["sha256"]
        )
        session = self.resolve(token)
        self.assertEqual({p["origin"]["member"] for p in session["export"]["packets"]}, {1, 2})
        for path in self.ws.repo.path.glob("work/*/catalog"):
            shutil.rmtree(path)
        self.assertEqual(self.resolve(token), session)
        self.assertEqual(tx["record"], self.resolve(tx["link"])["value"])
        self.assertEqual(self.export(**selection), before)
        csv = self.export(
            "csv",
            **selection,
            kinds=["transaction"],
            fields=["id", "value", "operation", "ordinal"],
        )
        self.assertEqual(csv["rows"][0]["value"], tx["record"]["value"])
        with self.assertRaisesRegex(Problem, "nested_csv_field"):
            self.export("csv", **selection, kinds=["transaction"], fields=["scope"])
        with self.assertRaisesRegex(Problem, "snapshot_mismatch") as mismatch:
            self.resolve(token, snapshot=self.old)
        self.assertEqual(mismatch.exception.details, dict(expected=self.old, supplied=self.pin))
        for invalid in (
            "/tmp/other",
            "https://invalid",
            1,
            token["session"],
            dict(token, workspace="0" * 64),
        ):
            with self.assertRaises(Problem):
                self.resolve(invalid)
        validate(self, before)
        validate(self, row)
        validate(self, token)

    def test_budget_atomic(self):
        size = (self.src / "conn.ndjson").stat().st_size
        limits = dict(file_bytes=size, records=1, candidates=1)
        for name, n in limits.items():
            with self.assertRaisesRegex(Problem, "interop_limit") as failure:
                self.ingest(limits={name: n - 1})
            self.assertEqual(failure.exception.artifact, name)
            self.assertFalse((self.ws.repo.path / "observations").exists())
        self.assertEqual(self.ingest(limits=limits), self.ingest())
        rows = self.export(kinds=["session"])["row_count"]
        self.assertEqual(self.export(kinds=["session"], limits=dict(rows=rows))["row_count"], rows)
        with self.assertRaisesRegex(Problem, "interop_limit"):
            self.export(kinds=["session"], limits=dict(rows=rows - 1))

    def test_chain_gap_is_visible_in_both_coverage_sources(self):
        target = self.src / "boundary"
        target.mkdir()
        for name in ("1.pcap", "3.pcap", "chain.json"):
            shutil.copyfile(ROOT / "fixtures/rotated/boundary" / name, target / name)
        key = self.call("import", dict(path="boundary/chain.json", gaps=[2]))["input"]
        self.pin = self.call("refresh", {})["snapshot"]
        doc = self.export(input=key, kinds=["coverage", "quality"])
        (view,) = [r["record"] for r in doc["rows"] if r["kind"] == "quality"]
        self.assertIn("chain_gap", {r["reason"] for r in view["rows"]})
        details = [r["record"] for r in doc["rows"] if r["kind"] == "coverage"]
        self.assertTrue(details)
        self.assertTrue(all(r["gaps"][0]["member"] == 2 for r in details))

    def test_case_reference_verified_against_snapshot(self):
        token = self.ingest()["candidates"][0]["link"]
        link = {k: token[k] for k in ("snapshot", "input", "session")}
        case = self.call(
            "case-export",
            dict(snapshot=self.pin, include_raw_bytes=True, selections=[dict(link=link)]),
        )
        refs = [case["manifest_sha256"]]
        doc = self.export(input=self.key, kinds=["session"], cases=refs)
        self.assertEqual(doc["case_references"], refs)
        self.assertFalse(doc["case_dependency_closure"])
        self.pin = self.old
        with self.assertRaisesRegex(Problem, "snapshot_mismatch"):
            self.export(cases=refs)

    def test_cli(self):
        def call(op, request):
            cmd = [
                sys.executable,
                "-B",
                "-m",
                "tools.desktop.workspace",
                "--workspace",
                self.root / "ws",
                "--capture-root",
                self.src,
                "--bin-dir",
                binary().parent,
                "--disk-bytes",
                str(512 << 20),
                op,
                canonical(request).decode(),
            ]
            return json.loads(subprocess.check_output(cmd, cwd=ROOT, timeout=30))

        result = call("import-observations", self.args)
        candidate = result["observations"][0]["candidates"][0]
        selector = dict(input=candidate["input"], sessions=[candidate["session"]])
        search = call(
            "search-transactions", dict(snapshot=self.pin, mode="complete", selector=selector)
        )
        receipt = call("evidence-export", dict(snapshot=self.pin, format="ndjson", **selector))
        path = self.root / "ws" / receipt["file"]
        doc = interop_export.decode(
            path.read_bytes(), "ndjson", interop.Limits({}, self.ws.native.flag)
        )
        self.assertEqual(
            [row["record"] for row in doc["rows"] if row["kind"] == "transaction"], search["rows"]
        )

    def test_loss_table_covers_each_native_field(self):
        policy = json.loads((FIXTURES / "fields.json").read_bytes())
        self.assertFalse(policy["third_party_equivalence"])
        for kind, names in interop_export.KINDS.items():
            for name in names:
                spec = (
                    ROOT / "docs/schemas" / (name.removeprefix("pcap-evidence.") + ".schema.json")
                )
                fields = set(json.loads(spec.read_bytes())["properties"])
                rules = policy["records"][name]
                self.assertEqual(
                    fields & interop_export.CSV_FIELDS[kind], set(rules["csv_scalar_if_selected"])
                )
                self.assertEqual(
                    fields - interop_export.CSV_FIELDS[kind], set(rules["csv_omitted"])
                )

    def test_unknown_snapshot_and_untrusted_links(self):
        link = self.ingest()["candidates"][0]["link"]
        with self.assertRaisesRegex(Problem, "snapshot_dependency_missing"):
            self.resolve(link, snapshot="b" * 64)
        with self.assertRaisesRegex(Problem, "identity_mismatch"):
            self.resolve(dict(link, case="a" * 64))
        with self.assertRaises(Problem):
            self.ingest(path="../conn.ndjson")
        with self.assertRaises(Problem):
            self.ingest(path="https://invalid")
        self.assertEqual(self.row(interface="unknown")["reason"], "interface_unmapped")

    def test_reader_stops_before_decoding_excess_rows(self):
        for fmt in ("ndjson", "csv"):
            header = dict(query=dict(fields=["id"]))
            raw = interop_export.encode(header, [dict(id=1)], fmt) + b"invalid\n"
            limits = interop.Limits(dict(limits=dict(rows=1)), self.ws.native.flag)
            with self.subTest(fmt=fmt), self.assertRaisesRegex(Problem, "interop_limit") as err:
                interop_export.decode(raw, fmt, limits)
            self.assertEqual(err.exception.artifact, "rows")

    def test_v1_reader_refuses_closure_claim(self):
        doc = self.export(kinds=["session"])
        doc["case_dependency_closure"] = True
        with self.assertRaises(Problem):
            interop_export.decode(canonical(doc), "json", interop.Limits({}, self.ws.native.flag))

    def test_pinned_samples(self):
        for name in ("external-observation", "evidence-export", "sensor-map", "evidence-link"):
            path = ROOT / "tools/tests/fixtures/schema_samples" / (name + ".v1.json")
            doc = json.loads(path.read_bytes())
            validate(self, doc)
