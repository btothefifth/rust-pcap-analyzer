"""Export under one view, reopen on a different filesystem, and verify each layer."""

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.desktop.investigation import archive, case_operations, case_reader, casefile
from tools.desktop.investigation.common import Problem, canonical, digest
from tools.desktop.workspace import Workspace
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.native import binary


class Cases(unittest.TestCase):
    def test_malformed_claims_do_not_mask_missing_members(self):
        name = "findings/0/attachments/" + "1" * 64
        _, raw = casefile.encode(dict(schema=casefile.SCHEMA, findings=42), {name: b"abc"})
        files = archive.decode(raw)
        del files[name]
        with self.assertRaisesRegex(Problem, "case_mismatch") as err:
            case_reader.verify(archive.encode(files))
        self.assertEqual(err.exception.artifact, name)

    @classmethod
    def setUpClass(cls):
        cls.base = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.sources = cls.base / "captures"
        cls.sources.mkdir()
        for k in ("modbus", "dnp3"):
            shutil.copytree(ROOT / f"fixtures/rotated/{k}", cls.sources / k)
        shutil.copyfile(
            ROOT / "crates/bundle/tests/fixtures/fc23-map.json", cls.sources / "map.json"
        )
        cls.ws = Workspace(cls.base / "sender", cls.sources, binary().parent)
        call = cls.ws.call
        call("init", {})
        for k in ("modbus", "dnp3"):
            call("import", {"path": f"{k}/chain.json"})
        snap = call("refresh", {})
        cls.snapshot = snap["snapshot"]
        page = call("query", dict(snapshot=cls.snapshot))
        cls.selected = []
        for k in ("modbus", "dnp3"):
            target = json.loads((cls.sources / k / "expected.json").read_bytes())["sessions"][
                "target"
            ]
            (link,) = [
                row["link"] for row in page["sessions"] if row["identity"] == target["identity"]
            ]
            (doc,) = call("open", dict(snapshot=cls.snapshot, link=link))["bundles"]
            cls.selected.append(dict(link=link, bundle_sha256=doc["bundle_sha256"]))
        cls.request = dict(snapshot=cls.snapshot, selections=cls.selected, include_raw_bytes=True)
        cls.first = call("case-export", cls.request)
        cls.raw = (cls.base / "sender" / cls.first["file"]).read_bytes()
        cls.identity = cls.first["manifest_sha256"]

    def export(self, **options):
        result = self.ws.call("case-export", {**self.request, **options})
        return (self.base / "sender" / result["file"]).read_bytes()

    def test_offline_receiver_and_reproduction(self):
        self.assertEqual(self.raw, self.export())
        receiver = Workspace(self.base / "empty", self.sources, binary().parent)
        (self.sources / "received.zip").write_bytes(self.raw)
        with patch("socket.socket.connect", side_effect=AssertionError("external connection")):
            result = receiver.call(
                "case-import", dict(path="received.zip", expected_manifest_sha256=self.identity)
            )
        self.assertEqual(result["manifest"], "expected_digest_matched")
        self.assertEqual(result["authenticity"], "not_established")
        self.assertEqual(len(result["findings"]), 2)
        for f in result["findings"]:
            self.assertEqual(f["closure"], "reproducible_offline")
            self.assertEqual(f["records"], "record_verified")
            self.assertEqual(f["derived"], "recomputed")
            self.assertEqual(f["full_source_audit"], "not_performed")
            self.assertEqual(f["reproduction"], "reproduced")
            for c in f["coordinates"]:
                self.assertIn("record_offset", c["origin"])
                self.assertIn("version", c["origin"]["object"])
                self.assertIn(c["member_path"], archive.decode(self.raw))
        receiver.native.paths["pcap-bundle"] = self.base / "missing"
        reopened = receiver.call("case-verify", dict(manifest_sha256=self.identity))
        for f in reopened["findings"]:
            self.assertEqual(f["reproduction"], "reproduction_unavailable")
            self.assertEqual(f["closure"], "reproducible_offline")
        whole = case_reader.verify(self.export(full_sources=True))
        self.assertEqual({f["full_source_audit"] for f in whole["findings"]}, {"audited"})

    def test_mapped_and_tampered_members(self):
        mapped = self.export(selections=[dict(self.selected[0], register_map="map.json")])
        check = case_reader.verify(mapped, call=self.ws.native, root=self.base)
        self.assertEqual(check["findings"][0]["reproduction"], "reproduced")
        self.assertIn("map", check["findings"][0]["dependencies"])
        identity, manifest, files = casefile.unpack(mapped)
        for member, at, layer in (
            ("records/1/1", 12, "records"),
            ("records/1/8", 90, "records"),
            ("session.pcapng", -10, "records"),
            ("model.json", 12, "interpretation"),
            ("bundle.json", 18, "derived"),
            ("replay.json", 23, "derived"),
        ):
            with self.subTest(member=member, at=at):
                name = "findings/0/" + member
                data = bytearray(files[name])
                data[at] ^= 1
                edited = dict(files)
                edited[name] = bytes(data)
                unchanged = archive.encode({**edited, "manifest.json": canonical(manifest)})
                _, resealed = casefile.encode(manifest, edited)
                for raw, reason in ((unchanged, "inventory"), (resealed, layer)):
                    with self.assertRaises(Problem) as issue:
                        case_reader.verify(raw)
                    self.assertEqual(issue.exception.details["layer"], reason)
                    self.assertEqual(issue.exception.artifact, name)
        noncanonical = archive.encode({**files, "manifest.json": canonical(manifest) + b"\n"})
        with self.assertRaises(Problem):
            case_reader.verify(noncanonical)
        _, forged = casefile.encode(dict(manifest, workspace="1" * 64), files)
        result = case_reader.verify(forged)
        self.assertEqual(result["manifest"], "integrity_only")
        with self.assertRaises(Problem) as mismatch:
            case_reader.verify(forged, identity)
        self.assertEqual(mismatch.exception.details["layer"], "manifest")

    def test_omission_selection_and_index_limits(self):
        references = self.export(mode="references_only", include_raw_bytes=False)
        self.assertNotIn(bytes.fromhex("1700abcd0002"), references)
        self.assertNotIn(b"abcd00020007", references)
        result = case_reader.verify(references)
        self.assertIn("sensitive", result["warning"])
        self.assertEqual({r["records"] for r in result["findings"]}, {"unavailable"})

        def source(obj):
            path = self.sources / Path(obj["key"]).stem / (obj["version"][1:] + ".pcap")
            return path.read_bytes()

        result = case_reader.verify(references, external=source)
        self.assertEqual({f["records"] for f in result["findings"]}, {"record_verified"})
        broken = case_reader.verify(references, external=lambda o: bytes(len(source(o))))
        self.assertEqual({f["records"] for f in broken["findings"]}, {"invalid"})
        slice_result = case_reader.verify(self.export(mode="selected_records"))
        for finding in slice_result["findings"]:
            self.assertEqual(finding["closure"], "selected_records")
            self.assertEqual(finding["records"], "record_verified")
            self.assertEqual(finding["reproduction"], "reproduction_unavailable")
        size = max(len(v) for k, v in archive.decode(self.raw).items() if "/indexes/" in k)
        self.assertEqual(self.raw, self.export(index_limit=size))
        omitted = self.export(index_limit=size - 1)
        issues = case_reader.verify(omitted)["findings"]
        self.assertIn("not_checkable_in_package", {f["index_binding"] for f in issues})
        self.assertIn("reproducible_with_sources", {f["closure"] for f in issues})

    def test_manifest_revision_cross_snapshot_and_sharing(self):
        result = self.ws.call(
            "case-revise", dict(manifest_sha256=self.identity, note="Review second word")
        )
        raw = (self.base / "sender" / result["file"]).read_bytes()
        _, manifest, files = casefile.unpack(raw)
        self.assertEqual(manifest["previous"], self.identity)
        original = casefile.unpack(self.raw)[2]
        self.assertNotEqual(original.pop("note.txt"), files.pop("note.txt"))
        self.assertEqual(files, original)
        other = dict(self.selected[1], link=dict(self.selected[1]["link"], snapshot="1" * 64))
        for kwargs, reason in (
            (dict(external=True), "sharing_acknowledgement"),
            (dict(include_raw_bytes=False), "raw_bytes_acknowledgement"),
            (dict(selections=[other]), "snapshot_mismatch"),
        ):
            with self.assertRaises(Problem) as issue:
                self.export(**kwargs)
            self.assertEqual(issue.exception.code, reason)

    def test_pins_and_released_source_loss(self):
        # This scenario removes one test-only version, so it owns a separate workspace.
        service = Workspace(self.base / "release", self.sources, binary().parent)
        call = service.call
        call("init", {})
        for k in ("modbus", "dnp3"):
            call("import", dict(path=f"{k}/chain.json"))
        self.assertEqual(call("refresh", {})["snapshot"], self.snapshot)
        case = call("case-export", self.request)
        user = call("pin", dict(snapshot=self.snapshot))
        key = digest(dict(store="local", key="modbus.pcap", version="v2"))
        for record in (user, case):
            with self.assertRaises(Problem) as issue:
                case_operations.remove_source(service.repo, key)
            self.assertEqual(issue.exception.code, "pinned_by_case")
            self.assertEqual(
                call("release", dict(pin=record["pin"]))["outcome"], "released_by_policy"
            )
        self.assertEqual(case_operations.remove_source(service.repo, key), 1)
        for path in (service.repo.path / "work").glob("*/catalog"):
            shutil.rmtree(path)
        verified = call(
            "case-verify", dict(manifest_sha256=case["manifest_sha256"], pin=case["pin"])
        )
        self.assertEqual(verified["workspace"]["outcome"], "dependency_missing")
        self.assertEqual(verified["workspace"]["missing"][0]["key"], key)
        self.assertEqual(verified["findings"][0]["reproduction"], "reproduced")

    def test_removed_members_cannot_inherit_an_offline_claim(self):
        attachment = self.sources / "labels.json"
        attachment.write_bytes(b'{"revision":"operator-A"}')
        raw = self.export(
            selections=[dict(self.selected[0], attachments={"annotations": [attachment.name]})]
        )
        _, manifest, files = casefile.unpack(raw)
        for prefix, categories in (
            ("attachments/", {"annotations"}),
            ("records/2/", {"cited_records", "session_records", "pairing"}),
        ):
            edited = {k: v for k, v in files.items() if not k.startswith("findings/0/" + prefix)}
            _, trimmed = casefile.encode(manifest, edited)
            with self.assertRaises(Problem) as issue:
                case_reader.verify(trimmed)
            self.assertEqual(issue.exception.code, "closure_claim_unsupported")
            self.assertTrue(categories.issubset(issue.exception.details["categories"]))

    def test_rejected_publication_retains_no_destination_and_can_retry(self):
        with patch.object(archive, "publish", side_effect=OSError("link failed")):
            with self.assertRaises(Problem):
                self.export(note="interrupted case")
        raw = self.export(note="interrupted case")
        case_reader.verify(raw)

    def test_manifest_schema_and_golden(self):
        validator = Validator(
            json.loads((ROOT / "docs/schemas/case-manifest.v1.schema.json").read_bytes())
        )
        golden = ROOT / "tools/tests/fixtures/schema_samples/case-manifest.v1.json"
        for raw in (golden.read_bytes().rstrip(), archive.decode(self.raw)["manifest.json"]):
            doc = json.loads(raw)
            self.assertEqual(canonical(doc), raw)
            self.assertEqual(validator.errors(doc), [])
            self.assertTrue(validator.errors(dict(doc, mode="unsupported")))
