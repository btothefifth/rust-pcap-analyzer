"""Check the pilot's scoring anchors and the package exchanged between investigators."""

import shutil
import tempfile
import unittest
from pathlib import Path

from scripts import demo, prepare_pilot
from tools.desktop.investigation.common import read
from tools.desktop.workspace import Workspace
from tools.tests.native import binary


class Pilot(unittest.TestCase):
    def test_pinned_case_and_independent_coverage_checks(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())) / "pilot"
        executables = binary().parent
        setup = prepare_pilot.prepare(root, executables)
        self.assertEqual(setup, read(root / "pilot.json"))
        with self.assertRaises(FileExistsError):
            prepare_pilot.prepare(root, executables)
        self.assertFalse(list((root / "captures").rglob("*.expected.json")))
        self.assertFalse(list((root / "captures").rglob("expected.json")))
        workspace = Workspace(
            root / "workspace", root / "captures", executables, max_bytes=demo.WORKSPACE_BYTES
        )
        pin, inputs = setup["snapshot"], setup["inputs"]
        for name, field, value in (
            ("modbus", "read_start_zero_based", 43981),
            ("dnp3", "iin", 2192),
        ):
            target = read(demo.FIXTURES / name / "expected.json")["sessions"]["target"]
            selected = demo.select(workspace.call, pin, target)
            self.assertEqual(selected["link"]["input"], inputs[name])
            demo.inspect(workspace.call, selected, field, value)
        quality = workspace.call("quality", dict(snapshot=pin, input=inputs["partial"]))
        self.assertTrue(
            any(
                row["reason"] == "fragment_set_open_at_member_end" and row["count"] == 1
                for row in quality["rows"]
            )
        )
        request = dict(snapshot=pin, selector=dict(input=inputs["process"]))
        receipt = workspace.call("timeline-case", request)
        inbox = root / "received"
        inbox.mkdir()
        shutil.copyfile(root / "workspace" / receipt["file"], inbox / "case.zip")
        receiver = Workspace(root / "receiver", inbox, executables, max_bytes=demo.WORKSPACE_BYTES)
        result = receiver.call(
            "case-import",
            dict(path="case.zip", expected_manifest_sha256=receipt["manifest_sha256"]),
        )
        self.assertEqual(result["manifest"], "expected_digest_matched")
        self.assertEqual(len(result["findings"]), 9)
        self.assertTrue(all(r["reproduction"] == "reproduced" for r in result["findings"]))
        report = result["timeline"]
        points = [r for r in report["rows"] if r["address"] == 100]
        self.assertEqual(
            [(r["kind"], r["raw_words"]) for r in points[:4]],
            [
                ("value_reported", [2000]),
                ("write_requested", [2500]),
                ("write_acknowledged", [2500]),
                ("value_reported", [2500]),
            ],
        )
        self.assertTrue(any(r["source_function"] == 23 for r in points))
        self.assertFalse(any(r["physical_effect_verified"] for r in points))
        (event,) = [h for h in report["history"] if h["write"] == points[1]["id"]]
        self.assertEqual(
            [e["status"] for e in event["events"]], ["requested", "acknowledged", "read_back"]
        )
        (mapped,) = [m for m in report["interpretations"] if m["row_id"] == points[1]["id"]]
        self.assertEqual((mapped["value"], mapped["unit"]), ("25", "psi"))
        self.assertIn("transport_discontinuity", {b["reason"] for b in report["bands"]})
