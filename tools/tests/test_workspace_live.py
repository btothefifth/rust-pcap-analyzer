"""Admit a completed local recording through the real workspace CLI."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.desktop.investigation import repository
from tools.desktop.investigation.common import Problem
from tools.desktop.workspace import Workspace
from tools.product import live
from tools.tests import ROOT, test_live
from tools.tests.native import require_binary


@unittest.skipUnless(os.name == "posix", "private executable provider fixture")
class WorkspaceLive(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.captures = self.root / "captures"
        self.request = dict(path="station/morning")
        self.directory = self.captures / self.request["path"]
        self.directory.parent.mkdir(parents=True)
        self.ws = self.root / "workspace"
        self.pointer = self.ws / "investigation/current"
        self.product = require_binary(self, "pcap-product")
        provider = self.root / "dumpcap"
        provider.write_text(f"#!{sys.executable}\n" + test_live.PROVIDER)
        provider.chmod(0o700)
        self.record(test_live.fixture())
        self.cli("init")

    def record(self, data):
        (self.root / "source").write_bytes(data)
        output = subprocess.check_output(
            [
                self.product,
                "live",
                self.directory,
                "--allow-live-capture",
                "--interface",
                "test0",
                "--all-packets",
                "--duration",
                "2",
                "--max-packets",
                "3",
                "--max-source-bytes",
                "4096",
                "--max-output-bytes",
                "131072",
            ],
            env={"PATH": str(self.root)},
            timeout=5,
        )
        self.receipt = json.loads(output)

    def cli(self, operation, body=None, *, error=None):
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "tools.desktop.workspace",
                "--workspace",
                self.ws,
                "--capture-root",
                self.captures,
                "--bin-dir",
                self.product.parent,
                "--disk-bytes",
                str(256 << 20),
                operation,
                json.dumps(body or {}),
            ],
            cwd=ROOT,
            capture_output=True,
            timeout=10,
        )
        if error:
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(result.stdout, b"")
            failure = json.loads(result.stderr)
            self.assertEqual(failure["error"], error, failure)
            return failure
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_import_retry_and_query_without_original_recording(self):
        first = self.cli("import", self.request)
        self.assertTrue(first["changed"])
        before = self.pointer.read_bytes()
        again = self.cli("import", self.request)
        self.assertEqual(again, dict(first, changed=False))
        source = self.request["path"] + "/capture.pcapng"
        # Only an explicit directory request requires the live recording.
        (self.directory / "receipt.json").unlink()
        self.assertEqual(self.cli("import", dict(path=source)), again)
        self.assertEqual(self.pointer.read_bytes(), before)
        self.directory.rename(self.root / "archived")
        snapshot = self.cli("refresh")
        (entry,) = snapshot["inputs"]
        self.assertEqual(entry["capture_point"], dict(store="local", key=source, version="v1"))
        self.assertEqual(entry["epoch"], self.receipt["source_sha256"])
        result = self.cli("query", dict(snapshot=snapshot["snapshot"], transport="udp"))
        (session,) = result["sessions"]
        self.assertEqual(session["frame_count"], "2")

    def test_retry_checks_all_three_files_and_stored_source(self):
        self.cli("import", self.request)
        before = self.pointer.read_bytes()
        for name in ("receipt.json", "events.ndjson", "capture.pcapng"):
            with self.subTest(name=name):
                file = self.directory / name
                original = file.read_bytes()
                file.unlink()
                issue = self.cli("import", self.request, error="incomplete_live_recording")
                self.assertEqual(issue["artifact"], name)
                if name == "receipt.json":
                    file.write_text(json.dumps(dict(self.receipt, source_sha256="0" * 64)))
                else:
                    file.write_bytes(bytes([original[0] ^ 1]) + original[1:])
                self.cli("import", self.request, error="invalid_live_recording")
                file.write_bytes(original)
        (stored,) = self.ws.glob("investigation/work/*/sources/0.pcap")
        stored.write_bytes(b"changed")
        issue = self.cli("import", self.request, error="source_mismatch")
        self.assertEqual(issue["artifact"], "stored_source")
        self.assertEqual(self.pointer.read_bytes(), before)

    def test_new_valid_recording_cannot_reuse_an_object_version(self):
        self.cli("import", dict(self.request, capture_point="first"))
        before = self.pointer.read_bytes()
        self.directory.rename(self.root / "archived")
        self.record(test_live.fixture(">"))
        issue = self.cli(
            "import", dict(self.request, capture_point="other"), error="source_mismatch"
        )
        self.assertEqual(issue["field"], "object_version")
        self.assertEqual(self.pointer.read_bytes(), before)

    def test_confined_regular_members_and_no_gaps(self):
        before = self.pointer.read_bytes()
        self.cli("import", dict(self.request, gaps=[1]), error="invalid_request")
        (self.captures / "alias").symlink_to(self.directory)
        self.cli("import", dict(path="alias"), error="path_outside_root")
        for name in ("receipt.json", "events.ndjson", "capture.pcapng"):
            with self.subTest(name=name):
                file = self.directory / name
                outside = file.rename(self.root / name)
                file.symlink_to(outside)
                self.cli("import", self.request, error="path_outside_root")
                file.unlink()
                outside.rename(file)
        events = self.directory / "events.ndjson"
        events.unlink()
        os.mkfifo(events)
        self.cli("import", self.request, error="incomplete_live_recording")
        self.assertEqual(self.pointer.read_bytes(), before)

    def test_limits_cancellation_and_changed_source_during_staging(self):
        workspace = Workspace(self.ws, self.captures, self.product.parent, max_bytes=256 << 20)
        before = self.pointer.read_bytes()
        verify = live.verify

        def cancel(*args, **kwargs):
            self.assertTrue(workspace.call("cancel", {})["requested"])
            return verify(*args, **kwargs)

        def change(*args, **kwargs):
            receipt = verify(*args, **kwargs)
            (self.directory / "capture.pcapng").write_bytes(test_live.fixture(">"))
            return receipt

        source = int(self.receipt["source_bytes"])
        events = int(self.receipt["events_bytes"])
        for expected, context in (
            ("import_bytes", patch.object(repository, "MAX_BYTES", source - 1)),
            ("document_bytes", patch.object(repository, "MAX_DOC", events - 1)),
            ("import_cancelled", patch.object(live, "verify", cancel)),
            ("source_mismatch", patch.object(live, "verify", change)),
        ):
            with self.subTest(expected=expected):
                with context, self.assertRaises(Problem) as error:
                    workspace.call("import", self.request)
                self.assertEqual(error.exception.code, expected)
                self.assertEqual(self.pointer.read_bytes(), before)
                self.assertFalse(list((workspace.repo.path / "work").iterdir()))
                self.assertFalse(workspace.budget.reservations)

        (self.directory / "capture.pcapng").write_bytes(test_live.fixture())
        with (
            patch.object(repository, "MAX_BYTES", source),
            patch.object(repository, "MAX_DOC", events),
        ):
            self.assertTrue(workspace.call("import", self.request)["changed"])
