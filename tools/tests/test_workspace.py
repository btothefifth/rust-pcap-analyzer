"""Workspace publication, receipt lifetime and admission at offline limits."""

import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.product_fixtures import packet, pcap
from tools.desktop import workspace
from tools.desktop.investigation import repository
from tools.desktop.investigation.common import Problem, canonical, read
from tools.desktop.storage import census
from tools.desktop.workspace import IMPORT_PEAK, Workspace
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.native import binary


class Investigation(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.files = self.root / "captures"
        self.ws = self.root / "work"
        shutil.copytree(ROOT / "fixtures/rotated/modbus", self.files)
        self.service = self.restart()
        self.service.call("init", {})
        self.path = dict(path="chain.json")

    def restart(self, **kwargs):
        return Workspace(self.ws, self.files, binary().parent, **kwargs)

    def fails(self, error, op, body, service=None):
        with self.assertRaises(Problem) as result:
            (service or self.service).call(op, body)
        self.assertEqual(result.exception.code, error, result.exception.as_dict())
        return result.exception.as_dict()

    def test_verified_noop_and_version_change(self):
        repo = self.service.repo
        sample = ROOT / "tools/tests/fixtures/schema_samples/workspace-manifest.v1.json"
        self.assertEqual(canonical(repository.stored(repo.load())) + b"\n", sample.read_bytes())
        self.assertTrue(self.service.call("import", self.path)["changed"])
        before = repo.pointer.read_bytes()
        self.assertFalse(self.restart().call("import", self.path)["changed"])
        member = self.files / "2.pcap"
        member.write_bytes(member.read_bytes() + b"x")
        error = self.fails("source_mismatch", "import", self.path)
        self.assertEqual(error["field"], "object_version")
        self.assertEqual(repo.pointer.read_bytes(), before)

    def test_a_state_names_only_what_a_snapshot_changes(self):
        """A recorder with a thousand files adds a thousand snapshots of the same inputs."""

        def sha(*name):
            return hashlib.sha256(repr(name).encode()).hexdigest()

        inputs, snapshots = {}, {}
        for n in range(1000):
            inputs = inputs | {sha("input", n // 20): sha("version", n)}
            if n % 100 == 99:
                del inputs[min(inputs)]
            snapshots[sha("snapshot", n)] = inputs
        state = dict(repository.initial(), inputs=inputs, snapshots=snapshots, revision=1)
        state["current_snapshot"] = sha("snapshot", 999)
        repo = self.service.repo
        repo.commit(state)
        self.assertEqual(repo.load(), state)
        self.assertEqual(list(repo.load()["snapshots"]), list(snapshots))
        path = repo.path / "manifests" / repository.state_name(state)
        self.assertLess(path.stat().st_size, 300_000)
        schema = read(ROOT / "docs/schemas/workspace-manifest.v1.schema.json")
        self.assertEqual(Validator(schema).errors(read(path)), [])
        # The order, which `digest` ignores elsewhere, is what the differences follow.
        for pin in list(snapshots)[::3]:
            del state["snapshots"][pin]
        repo.commit(state)
        self.assertEqual(repo.load(), state)

    def test_old_page_survives_repair_restart_and_refresh(self):
        call = self.service.call
        member = self.files / "2.pcap"
        source = member.read_bytes()
        member.unlink()
        self.assertEqual(self.fails("chain_member_missing", "import", self.path)["member"], 2)
        call("import", dict(self.path, gaps=[2]))
        first = call("refresh", {})
        args = dict(snapshot=first["snapshot"], limit=1)
        page = call("query", args)
        self.assertTrue(page["next_cursor"])
        args.update(cursor=page["next_cursor"])
        second = call("query", args)
        member.write_bytes(source)
        call("import", self.path)
        again = self.restart().call
        self.assertEqual(again("status", {})["snapshot"], first["snapshot"])
        self.assertEqual(again("query", args), second)
        last = again("refresh", {})
        self.assertNotEqual(last["snapshot"], first["snapshot"])
        self.assertEqual(again("query", args), second)
        self.fails("snapshot_mismatch", "query", dict(args, snapshot=last["snapshot"]))
        self.fails(
            "snapshot_mismatch",
            "open",
            dict(snapshot=last["snapshot"], link=page["sessions"][0]["link"]),
        )
        lost = []
        repo = self.service.repo
        for path in (repo.path / "work").glob("*/ledger/prepared/*/receipt.json"):
            lost.append(path)
        self.assertTrue(lost)
        for path in lost:
            path.unlink()
        missing = self.fails(
            "snapshot_dependency_missing", "query", dict(snapshot=last["snapshot"])
        )
        self.assertTrue(any(x.endswith("receipt.json") for x in missing["missing"]))

    def test_lone_capture_distinct_points_and_unassigned(self):
        call = self.service.call
        lone = dict(path="packet.pcap")
        path = self.files / lone["path"]
        path.write_bytes(pcap([packet(b"control", "udp")]))
        for req in (lone, dict(lone, capture_point="local")):
            call("import", req)
        view = call("refresh", {})
        self.assertEqual(
            {v["epoch"] for v in view["inputs"]}, {hashlib.sha256(path.read_bytes()).hexdigest()}
        )
        self.assertEqual([v["header_sha256"] for v in view["inputs"]], [None, None])
        self.assertEqual({type(v["capture_point"]) for v in view["inputs"]}, {dict, str})
        rows = call("query", dict(snapshot=view["snapshot"]))["sessions"]
        self.assertEqual(len({r["identity"] for r in rows}), 2)
        for row in rows:
            self.assertEqual(
                call("open", dict(snapshot=view["snapshot"], link=row["link"]))["verification"],
                "record_verified",
            )
        frame = bytearray(packet(b"12345678", "udp"))
        frame[20:22] = b"\x20\x00"
        (self.files / "open.pcap").write_bytes(pcap([frame]))
        call("import", dict(path="open.pcap"))
        after = call("refresh", {})
        (row,) = call("unassigned", dict(snapshot=after["snapshot"]))["rows"]
        self.assertEqual(row["reason"], "fragment_set_open_at_member_end")

    def test_failed_operation_releases_writer_without_publication(self):
        call = self.service.call
        before = call("status", {})
        old = repository.inspect_file

        def interrupt(path, flag, destination=None, **options):
            if destination:
                self.fails("workspace_busy", "refresh", {})
                self.assertTrue(call("cancel", {})["requested"])
            return old(path, flag, destination, **options)

        def cancel_build(*args):
            call("cancel", {})
            return build(*args)

        build = repository.ingest_rotation
        for name, wrapper in (("inspect_file", interrupt), ("ingest_rotation", cancel_build)):
            with patch.object(repository, name, wrapper):
                self.assertEqual(
                    self.fails("import_cancelled", "import", self.path)["action"], "retry_import"
                )
            self.assertEqual(call("status", {}), before)
            self.assertFalse(list((self.service.repo.path / "work").iterdir()))
            self.assertFalse(self.service.budget.reservations)
        (self.files / "bad.pcap").write_bytes(bytes(32))
        with self.assertRaises(Problem) as result:
            call("import", {"path": "bad.pcap"})
        issue = result.exception.as_dict()
        self.assertEqual(issue["member"], 0)
        self.assertEqual(issue["action"], "replace_member")
        self.assertIn("offset", issue)
        self.assertIn("field", issue)
        self.assertEqual(call("status", {}), before)
        self.assertTrue(call("import", self.path)["changed"])

    def test_disk_and_import_admission_at_limit(self):
        limit = census(self.ws).bytes + IMPORT_PEAK
        self.fails("workspace_disk_budget", "import", self.path, self.restart(max_bytes=limit - 1))
        size = sum((self.files / f"{n}.pcap").stat().st_size for n in (1, 2))
        with patch.object(workspace, "MAX_SOURCE", size - 1):
            self.fails("import_bytes", "import", self.path)
        with patch.object(workspace, "MAX_SOURCE", size):
            self.assertTrue(self.restart(max_bytes=limit).call("import", self.path)["changed"])

    def test_missing_prefix_reopened_and_repaired(self):
        call = self.service.call
        member = self.files / "1.pcap"
        saved = member.read_bytes()
        member.unlink()
        call("import", dict(self.path, gaps=[1]))
        first = call("refresh", {})
        page = call("query", dict(snapshot=first["snapshot"]))
        suffix = json.loads((self.files / "expected.json").read_bytes())["sessions"]["target"][
            "resume_identity"
        ]
        (row,) = [s for s in page["sessions"] if s["identity"] == suffix]
        selection = dict(snapshot=first["snapshot"], link=row["link"])
        opened = call("open", selection)
        (bundle,) = opened["bundles"]
        (tail,) = bundle["undecoded"]
        self.assertEqual(tail["reason"], "chain_gap")
        self.assertFalse(any(f["name"] == "read_start_zero_based" for f in bundle["fields"]))
        self.assertIn("chain_gap", [b["reason"] for b in call("replay", selection)["boundaries"]])
        member.write_bytes(saved)
        call("import", self.path)
        self.assertEqual(call("refresh", {})["inputs"][0]["revision"], "2")
        self.assertEqual(self.restart().call("open", selection), opened)

    def test_manifest_relocation_and_changed_executable(self):
        other = Workspace(self.root / "another", self.files, binary().parent)
        other.call("init", {})
        for service in (self.service, other):
            service.call("import", self.path)
            service.call("refresh", {})
        self.assertEqual(self.service.repo.load(), other.repo.load())
        original = other.call("refresh", {})
        replacement = self.root / "alternate-history"
        replacement.write_bytes(b"different identity")
        other.native.paths["pcap-history"] = replacement
        updated = other.call("refresh", {})
        self.assertNotEqual(updated["snapshot"], original["snapshot"])
        self.assertEqual(updated["inputs"], original["inputs"])
        error = self.fails(
            "snapshot_dependency_missing", "query", dict(snapshot=original["snapshot"]), other
        )
        self.assertEqual(error["missing"], ["pcap-history"])

    def test_cancel_before_pointer_replacement_is_retriable(self):
        before = self.service.repo.pointer.read_bytes()
        with patch.object(
            self.service.repo,
            "before_publish",
            side_effect=Problem("import_cancelled", "operation", "retry_import"),
        ):
            self.fails("import_cancelled", "import", self.path)
        self.assertEqual(self.service.repo.pointer.read_bytes(), before)
        self.assertTrue(self.service.call("import", self.path)["changed"])
