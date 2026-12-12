"""Check immutable annotations, graph rendering, retention and archive contents."""

import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from tools.desktop.investigation import topology
from tools.desktop.investigation.common import Problem, canonical, digest, read
from tools.desktop.workspace import Workspace
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.native import binary


class Topology(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.workspace = Workspace(self.root, ROOT / "fixtures/topology", binary().parent)
        self.call = self.workspace.call
        self.key = self.call("import", dict(path="alpha.json"))["input"]
        self.pin = self.call("refresh", {})["snapshot"]
        self.graph = self.call("topology", dict(snapshot=self.pin))
        self.ids = [n["id"] for n in self.graph["nodes"]]

    def rename(self, pin, name):
        label = dict(name=name, roles=["operator"], aliases=["Station A"], endpoint=self.ids[0])
        asset = dict(
            name=name,
            roles=[],
            aliases=[],
            id=digest("asset"),
            endpoints=self.ids[:2],
            valid_from_ns="0",
            valid_until_ns="2000000000000000000",
        )
        return self.call("annotate", dict(snapshot=pin, labels=[label], assets=[asset]))["snapshot"]

    def test_labels_and_joins_do_not_change_addresses(self):
        old = self.rename(self.pin, "Earlier station")
        view = self.call("topology", dict(snapshot=old))
        self.assertIn("Earlier station", json.dumps(view))
        self.assertEqual(
            {n["id"] for n in view["nodes"] if n["kind"] == "observed_endpoint"}, set(self.ids)
        )
        self.assertTrue(
            any(
                n["kind"] == "asset_candidate" and n["endpoints"] == self.ids[:2]
                for n in view["nodes"]
            )
        )
        new = self.rename(old, "New station")
        self.assertNotEqual(new, old)
        self.assertNotIn("Earlier station", json.dumps(self.call("topology", dict(snapshot=new))))
        self.assertEqual(canonical(view), canonical(self.call("topology", dict(snapshot=old))))
        rollback = self.call("select-annotations", dict(snapshot=new, revision="1"))
        self.assertEqual(rollback["snapshot"], old)
        self.assertEqual(
            self.call("annotations", dict(snapshot=new))["annotations"]["revision"], "2"
        )
        with self.assertRaises(Problem) as err:
            self.call("topology", dict(snapshot=new, edge=view["edges"][0]["link"]))
        self.assertEqual(err.exception.code, "snapshot_mismatch")

    def test_annotated_case_holds_original_revision(self):
        old = self.rename(self.pin, "Pump")
        source = topology.revision_path(self.workspace.repo, "1")
        original = source.read_bytes()
        selection = next(
            s["link"]
            for s in self.call(
                "query", dict(snapshot=old, time_ns=["1700000000000000000", "1700000001000000000"])
            )["sessions"]
            if s["input"] == self.key
        )
        case = self.call(
            "case-export",
            dict(snapshot=old, include_raw_bytes=True, selections=[dict(link=selection)]),
        )
        with zipfile.ZipFile(self.root / case["file"]) as z:
            self.assertIn(
                original, [z.read(name) for name in z.namelist() if "/attachments/" in name]
            )
        new = self.rename(old, "Renamed")
        with self.assertRaises(Problem) as err:
            self.call("delete-annotations", dict(snapshot=new, revision="1"))
        self.assertEqual(err.exception.code, "pinned_by_case")
        self.assertEqual(original, source.read_bytes())
        proof = self.call(
            "case-verify", dict(pin=case["pin"], manifest_sha256=case["manifest_sha256"])
        )
        self.assertEqual(proof["workspace"]["outcome"], "available")

    def test_typed_documents(self):
        pin = self.rename(self.pin, "Meter")
        for kind, doc in [
            ("asset-annotations", self.call("annotations", dict(snapshot=pin))["annotations"]),
            ("topology-export", self.call("topology", dict(snapshot=pin))),
        ]:
            stem = kind + ".v1"
            validate = Validator(read(ROOT / f"docs/schemas/{stem}.schema.json"))
            sample = read(ROOT / f"tools/tests/fixtures/schema_samples/{stem}.json")
            self.assertEqual(validate.errors(sample), [])
            self.assertEqual(validate.errors(doc), [])
        bad = dict(
            schema=topology.SCHEMA,
            revision="1",
            labels=[dict(aliases=[], roles=[], endpoint="a" * 64, name="test")],
            assets=[],
        )
        with self.assertRaises(Problem):
            topology.validate(bad, set(self.ids))
        with self.assertRaises(Problem):
            self.rename(pin, "\tbad label")
