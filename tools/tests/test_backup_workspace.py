"""Verify restored investigations without relying on the original location."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import backup_workspace as backup
from scripts import demo, qualify
from tools.desktop.investigation.common import Problem
from tools.desktop.workspace import Workspace
from tools.tests.native import binary


class Backup(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.bin = binary().parent
        self.source = self.root / "source"
        self.copy = self.root / "copy"

    def test_restore_pins_replays_and_historical_catalogs(self):
        ws, request, case, _ = demo.demonstrate(self.root, self.bin, qualify.extend)
        original = backup.inventory(ws.repo)
        command = [
            sys.executable,
            "-B",
            "-m",
            "scripts.backup_workspace",
            self.source,
            self.copy,
            "--bin",
            self.bin,
            "--external-bytes",
            "17000000000",
        ]
        receipt = json.loads(subprocess.check_output(command, timeout=90))
        self.assertEqual(receipt["snapshots"], 4)
        self.assertEqual(original, backup.inventory(ws.repo))
        self.source.rename(self.root / "unavailable")
        destination = self.root / "restored"
        with self.assertRaisesRegex(Problem, "backup_mismatch"):
            backup.transfer(self.copy, destination, self.bin, "0" * 64)
        self.assertFalse(destination.exists())
        self.assertEqual(
            receipt, backup.transfer(self.copy, destination, self.bin, receipt["inventory_sha256"])
        )
        self.copy.rename(self.root / "offline")
        restored = Workspace(destination, destination, self.bin)
        self.assertEqual(backup.inventory(restored.repo), original)
        qualify.verify_case(restored, request, case)

    def test_no_clobber_and_no_publication_on_failed_rebuild(self):
        ws, *_ = demo.demonstrate(self.root, self.bin)
        with backup.owner(self.source), self.assertRaises(FileExistsError):
            backup.transfer(self.source, self.copy, self.bin)
        with self.assertRaisesRegex(Problem, "invalid_path"):
            backup.transfer(self.source, self.source / "sub", self.bin)
        with patch.object(backup, "search", side_effect=OSError), self.assertRaises(OSError):
            backup.transfer(self.source, self.copy, self.bin)
        self.assertFalse((self.copy / "investigation/current").exists())
        with self.assertRaises(FileExistsError):
            backup.transfer(self.source, self.copy, self.bin)
        file = next(ws.repo.path.glob("work/*/sources/*.pcap"))
        file.write_bytes(bytes(file.stat().st_size))
        with self.assertRaisesRegex(Problem, "source_mismatch"):
            backup.transfer(self.source, self.root / "bad", self.bin)
        self.assertFalse((self.source / ".owner.lock").exists())
