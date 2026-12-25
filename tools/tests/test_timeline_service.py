"""Exercise the public workspace API with a real mapped capture."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.timeline_fixture import NAME
from tools.desktop.investigation import replay
from tools.desktop.investigation.common import Problem, canonical
from tools.desktop.workspace import Workspace
from tools.tests.native import binary

CAPTURES = Path(__file__).resolve().parents[2] / "fixtures/semantics"


class TimelineWorkspace(unittest.TestCase):
    def test_links_and_pages_are_bound_to_snapshot_and_query(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        ws = Workspace(folder / "ws", CAPTURES, binary().parent)
        ws.call("import", dict(path=NAME + ".pcap", capture_point="local"))
        req = dict(snapshot=ws.call("refresh", dict(register_map=NAME + ".map.json"))["snapshot"])
        ws.replays = replay.Replay(ws)
        with patch.object(ws.replays, "read_verified", wraps=ws.replays.read_verified) as verified:
            report = ws.call("timeline", req)
        self.assertEqual(verified.call_count, 2 * len(report["jobs"]))
        self.assertEqual(len(report["rows"]), 56)
        self.assertEqual(len(report["jobs"]), 9)
        for session, edge in report["edges"].items():
            result = ws.call("topology", dict(req, edge=edge))
            self.assertIn(session, [item["link"]["session"] for item in result["sessions"]])
        page = ws.call("timeline-page", dict(req, page_size=1))
        point = page["points"][0]
        cursor = page["next_cursor"]
        rest = ws.call("timeline-page", dict(req, page_size=200, cursor=cursor))
        self.assertEqual(page["rows"] + rest["rows"], report["rows"])
        self.assertIsNone(rest["next_cursor"])
        self.assertEqual(ws.call("timeline-point", dict(req, point=point))["row"], page["rows"][0])
        with self.assertRaises(Problem) as exc:
            ws.call("timeline-page", dict(req, page_size=201))
        self.assertEqual(exc.exception.code, "timeline_limit")
        with self.assertRaises(Problem) as exc:
            ws.call("timeline-page", dict(req, cursor=cursor, bin_ns=123))
        self.assertEqual(exc.exception.code, "projection_changed")
        self.assertEqual(ws.call("refresh", {})["snapshot"], req["snapshot"])
        second = ws.call("refresh", {"register_map": None})["snapshot"]
        self.assertNotEqual(second, req["snapshot"])
        for op, args in [
            ("timeline-page", dict(cursor=cursor)),
            ("timeline-point", dict(point=point)),
        ]:
            with self.assertRaises(Problem) as exc:
                ws.call(op, dict(args, snapshot=second))
            self.assertEqual(exc.exception.code, "snapshot_mismatch")
            self.assertEqual(exc.exception.details["expected"], second)
            self.assertEqual(exc.exception.details["supplied"], req["snapshot"])
        self.assertEqual(canonical(report), canonical(ws.call("timeline", req)))
        receipt = ws.call("timeline-case", req)
        self.assertTrue((folder / "ws" / receipt["file"]).is_file())

    def test_updated_map_leaves_prior_wire_and_mapped_snapshot_available(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        src = folder / "data"
        src.mkdir()
        capture = NAME + ".pcap"
        (src / capture).write_bytes((CAPTURES / capture).read_bytes())
        mapping = json.loads((CAPTURES / (NAME + ".map.json")).read_bytes())
        ws = Workspace(folder / "ws", src, binary().parent)
        ws.call("import", dict(path=capture, capture_point="local"))
        reports = []
        refs = []
        for version in ("1", "revised"):
            mapping["maps"][0]["version"] = version
            (src / "map.json").write_bytes(canonical(mapping))
            pin = ws.call("refresh", dict(register_map="map.json"))["snapshot"]
            report = ws.call("timeline", dict(snapshot=pin))
            reports.append(report)
            interpreted = {
                m["row_id"] for m in report["interpretations"] if m["version"] == version
            }
            row = next(item for item in report["rows"] if item["id"] in interpreted)
            refs.append(dict(snapshot=pin, key=row["analysis_key"]))
        first, second = reports
        self.assertNotEqual(first["key"], second["key"])
        self.assertNotEqual(first["interpretations"], second["interpretations"])
        self.assertEqual(canonical(first["wire"]), canonical(second["wire"]))
        diff = ws.call("diff-jobs", dict(old=refs[0], new=refs[1]))
        self.assertEqual(diff["changed_inputs"], ["maps"])
        self.assertEqual(ws.call("timeline", dict(snapshot=first["snapshot"])), first)
