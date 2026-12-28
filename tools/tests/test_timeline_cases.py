"""A receiver verifies a complete timeline after the sender and its sources disappear."""

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.desktop.investigation import (
    archive,
    case_reader,
    casefile,
    job_key,
    quality,
    timeline,
    timeline_cases,
    timeline_observations,
)
from tools.desktop.investigation.common import Problem, canonical, digest
from tools.desktop.workspace import Workspace
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.native import binary

_FIXTURE = "modbus_setpoint_timeline"


def _report(ws, pin):
    snapshot, inputs = ws.repo.open_snapshot(ws.repo.load(), pin)
    results = []
    for row in ws.call("query", dict(snapshot=pin))["sessions"]:
        name = row["input"]
        state = ws.call("run-job", dict(snapshot=pin, link=row["link"]))
        if state["state"] != "complete":
            raise AssertionError(state)
        job = job_key.envelope(snapshot, inputs[name], row["identity"])
        results.append((name, ws.replays.opened(job)[1]))
    views = {name: quality.build(ws, snapshot, data) for name, data in inputs.items()}
    return snapshot, inputs, timeline.build(snapshot, inputs, results, views), views


def _exported():
    """The snapshot, the report and the case of a sender that is gone."""
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        source = root / "capture"
        source.mkdir()
        for suffix in (".pcap", ".map.json"):
            path = ROOT / "fixtures/semantics" / (_FIXTURE + suffix)
            shutil.copyfile(path, source / path.name)
        ws = Workspace(root / "sender", source, binary().parent)
        ws.call("import", dict(path=_FIXTURE + ".pcap"))
        pin = ws.call("refresh", dict(register_map=_FIXTURE + ".map.json"))["snapshot"]
        snapshot, inputs, report, views = _report(ws, pin)
        receipt = timeline_cases.export(ws, snapshot, inputs, report, views)
        raw = (root / "sender" / receipt["file"]).read_bytes()
    if root.exists():
        raise AssertionError("temporary sender still exists")
    return pin, report, raw, receipt["manifest_sha256"]


def _resealed(raw, report):
    """The case with another report, and all digests of it made again."""
    _, manifest, files = casefile.unpack(raw)
    files["timeline.json"] = canonical(report)

    def repoint(claim):
        claim["query"]["timeline"]["sha256"] = digest(report)
        claim["query_sha256"] = digest(claim["query"])
        return claim

    for claim in manifest["findings"]:
        repoint(claim)
    for path, item in list(files.items()):
        if path.endswith("/claim.json"):
            files[path] = canonical(repoint(json.loads(item)))
    return casefile.encode(manifest, files)[1]


class TimelineCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pin, cls.report, cls.raw, cls.identity = _exported()

    def test_receiver_rebuilds_every_transaction(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "timeline.zip").write_bytes(self.raw)
        receiver = Workspace(root / "receiver", root, binary().parent)
        with patch("socket.socket.connect", side_effect=AssertionError("external connection")):
            result = receiver.call(
                "case-import", dict(path="timeline.zip", expected_manifest_sha256=self.identity)
            )
        self.assertEqual(canonical(result["timeline"]), canonical(self.report))
        self.assertEqual(result["snapshot"], self.pin)
        self.assertEqual(result["authenticity"], "not_established")
        _, manifest, files = casefile.unpack(self.raw, self.identity)
        schema = json.loads((ROOT / "docs/schemas/case-manifest.v1.schema.json").read_bytes())
        self.assertEqual(Validator(schema).errors(manifest), [])
        self.assertEqual(len(result["findings"]), len(self.report["jobs"]))
        refs = {}
        categories = set()
        for i, group in enumerate(result["findings"]):
            claim = manifest["findings"][i]
            self.assertEqual(claim["link"]["snapshot"], self.pin)
            key = claim["query"]["timeline"]["analysis_key"]
            self.assertIn(key, self.report["jobs"])
            self.assertNotEqual(key, self.pin)
            for j, transaction in enumerate([group, *group["transactions"]]):
                self.assertEqual(transaction["records"], "record_verified")
                self.assertEqual(transaction["derived"], "recomputed")
                self.assertEqual(transaction["closure"], "reproducible_offline")
                self.assertEqual(transaction["reproduction"], "reproduced")
                categories.update(transaction["dependencies"])
                prefix = f"findings/{i}/" + (f"transactions/{j}/" if j else "")
                bundle = json.loads(files[prefix + "bundle.json"])
                self.assertEqual(bundle["snapshot_sha256"], key)
                refs[key, bundle["bundle_sha256"]] = {r["sha256"] for r in bundle["references"]}
                for coord in transaction["coordinates"]:
                    self.assertIn(coord["member_path"], files)
        self.assertGreater(len(refs), casefile.MAX_FINDINGS)
        self.assertLessEqual(
            {
                "analysis",
                "map",
                "cited_records",
                "session_records",
                "coverage",
                "pairing",
                "conflict",
            },
            categories,
        )
        for row in result["timeline"]["rows"]:
            self.assertLessEqual(
                set(row["references"]), refs[row["analysis_key"], row["bundle_sha256"]]
            )
        with patch("subprocess.Popen", side_effect=AssertionError("optional native check")):
            offline = case_reader.verify(self.raw, self.identity)
        self.assertEqual(offline["timeline"], self.report)
        self.assertIs(offline["timeline_rebuilt"], True)
        self.assertTrue(
            all(f["reproduction"] == "reproduction_unavailable" for f in offline["findings"])
        )

    def test_missing_map_version_or_file_refuses_offline_claim(self):
        _, manifest, files = casefile.unpack(self.raw)
        path = "findings/0/model.json"
        model = json.loads(files[path])
        self.assertGreater(len(model["maps"]), 1)
        del model["maps"][0]
        for reseal in (True, False):
            for missing in (True, False):
                with self.subTest(reseal=reseal, missing=missing):
                    changed = dict(files)
                    if missing:
                        del changed[path]
                    else:
                        changed[path] = canonical(model)
                    if reseal:
                        _, raw = casefile.encode(manifest, changed)
                    else:
                        raw = archive.encode({**changed, "manifest.json": canonical(manifest)})
                    with self.assertRaisesRegex(Problem, "closure_claim_unsupported") as ctx:
                        case_reader.verify(raw)
                    self.assertIn("map", ctx.exception.details["categories"])

    def test_resealed_coverage_or_nested_claim_cannot_drop_evidence(self):
        _, manifest, files = casefile.unpack(self.raw)
        claim_path = next(
            p
            for p in files
            if p.endswith("/claim.json") and "pairing" in json.loads(files[p])["dependencies"]
        )
        for category in ("coverage", "pairing", "analysis"):
            with self.subTest(category=category):
                changed = dict(files)
                if category == "coverage":
                    del changed[next(p for p in files if p.startswith("coverage/"))]
                elif category == "analysis":
                    del changed["findings/0/analysis-manifest.json"]
                else:
                    claim = json.loads(files[claim_path])
                    del claim["dependencies"][category]
                    changed[claim_path] = canonical(claim)
                _, raw = casefile.encode(manifest, changed)
                with self.assertRaisesRegex(Problem, "closure_claim_unsupported") as ctx:
                    case_reader.verify(raw)
                self.assertIn(category, ctx.exception.details["categories"])

    def test_resealed_point_is_rebuilt_not_just_digest_checked(self):
        report = json.loads(canonical(self.report))
        report["rows"][0]["physical_effect_verified"] = True
        with self.assertRaisesRegex(Problem, "case_mismatch") as ctx:
            case_reader.verify(_resealed(self.raw, report))
        self.assertEqual(ctx.exception.artifact, "timeline.json")
        self.assertEqual(ctx.exception.details["layer"], "derived")

    def test_a_case_of_another_version_keeps_its_words_and_its_evidence_is_checked(self):
        """The other version had another word for a write without a reply."""
        identity = dict(timeline.identity(), builder_sha256=digest("another version"))
        words = {**timeline_observations._WITHOUT_REPLY, "unanswered": "response_not_observed"}
        with (
            patch.object(timeline, "identity", return_value=identity),
            patch.object(timeline_observations, "_WITHOUT_REPLY", words),
        ):
            _, report, raw, name = _exported()
        found = case_reader.verify(raw, name)
        self.assertEqual((found["timeline"], found["timeline_rebuilt"]), (report, False))
        self.assertEqual({f["derived"] for f in found["findings"]}, {"recomputed"})
        # What it says of itself has to agree, and all else that it says is made again.
        rows = report["rows"]
        at = next(i for i, row in enumerate(rows) if row["kind"] == "write_unconfirmed")
        year_2001 = dict(rows[at]["time"], unix_ns="1000000000000000000")

        def other(**fields):
            return dict(rows=[*rows[:at], dict(rows[at], **fields), *rows[at + 1 :]])

        changed = next(i for i, row in enumerate(rows) if row["kind"] == "change_observed")
        before = json.loads(canonical(rows[changed]))
        before["before"]["row"]["raw_words"] = [4242]
        value = [dict(report["interpretations"][0], value="4242"), *report["interpretations"][1:]]
        for what, change in dict(
            key=dict(key=digest("another report")),
            projection=dict(projection=timeline.identity()),
            result=other(analysis_key=digest("another result")),
            status=other(kind="write_acknowledged", status="write_acknowledged"),
            address=other(address=4242),
            words=other(raw_words=["dead"]),
            time=other(time=year_2001),
            before=dict(rows=[*rows[:changed], before, *rows[changed + 1 :]]),
            left_out=dict(rows=rows[1:]),
            value=dict(interpretations=value),
            wire=dict(wire=report["wire"][1:]),
            history=dict(history=[]),
        ).items():
            with (
                self.subTest(what),
                self.assertRaisesRegex(Problem, "case_mismatch"),
            ):
                case_reader.verify(_resealed(raw, dict(report, **change)))

    def test_rotated_selection_pins_chain_cursor_and_cross_member_frames(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        capture = ROOT / "fixtures/rotated/modbus"
        ws = Workspace(root / "sender", capture, binary().parent)
        name = ws.call("import", dict(path="chain.json"))["input"]
        pin = ws.call("refresh", {})["snapshot"]
        snapshot, inputs = ws.repo.open_snapshot(ws.repo.load(), pin)
        sid = json.loads((capture / "expected.json").read_bytes())["sessions"]["target"]["identity"]
        link = dict(input=name, snapshot=pin, session=sid)
        state = ws.call("run-job", dict(snapshot=pin, link=link))
        self.assertEqual(state["state"], "complete")
        job = job_key.envelope(snapshot, inputs[name], sid)
        views = {name: quality.build(ws, snapshot, inputs[name])}
        report = timeline.build(snapshot, inputs, [(name, ws.replays.opened(job)[1])], views)
        receipt = timeline_cases.export(ws, snapshot, inputs, report, views)
        raw = (root / "sender" / receipt["file"]).read_bytes()
        checked = case_reader.verify(raw, receipt["manifest_sha256"], call=ws.native, root=root)
        self.assertEqual(checked["timeline"], report)
        (finding,) = checked["findings"]
        self.assertEqual(finding["reproduction"], "reproduced")
        self.assertEqual({c["origin"]["member"] for c in finding["coordinates"]}, {1, 2})
        self.assertTrue(any(b["reason"] == "member_boundary" for b in report["bands"]))
        _, manifest, files = casefile.unpack(raw)
        member = "findings/0/manifest.json"
        export = json.loads(files[member])
        # Leave out a file that the replay needs.
        export["pins"]["receipts"].pop(0)
        files[member] = canonical(export)
        _, forged = casefile.encode(manifest, files)
        with self.assertRaisesRegex(Problem, "closure_claim_unsupported") as issue:
            case_reader.verify(forged)
        self.assertIn("analysis", issue.exception.details["categories"])
