"""Copy investigations and refuse the ones whose evidence is no longer whole."""

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import demo, qualify
from tools.desktop import backup, storage
from tools.desktop.investigation import integrity, retention
from tools.desktop.investigation.common import Problem
from tools.desktop.storage import OWNER, WorkspaceBusy, ownership, take
from tools.desktop.workspace import Workspace
from tools.tests import ROOT
from tools.tests.native import binary


def flip(path):
    raw = path.read_bytes()
    middle = len(raw) // 2
    path.write_bytes(raw[:middle] + bytes([raw[middle] ^ 1]) + raw[middle + 1 :])


class Backup(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.bin = binary().parent
        self.source = self.root / "source"
        self.copy = self.root / "copy"

    def command(self, source, destination):
        module = ["-m", "tools.desktop.backup", source, destination, "--bin-dir", self.bin]
        return [sys.executable, "-B", *module]

    def pinned_result(self, ws, pin):
        rows = retention.record(ws.repo.path, pin)["dependencies"]
        (key,) = {
            r["key"] for r in rows if r["kind"] == "replay_result" and r["key"] != r["sha256"]
        }
        return ws.repo.path / "results" / key

    def test_a_copy_reproduces_everything_without_the_original(self):
        ws, request, case, _ = demo.demonstrate(self.root, self.bin, qualify.extend)
        ws.call("search-transactions", dict(snapshot=request["snapshot"], mode="complete"))
        original = backup.inventory(ws.repo)
        self.assertTrue((ws.repo.path / "search.v1").is_file())
        self.assertFalse([row for row in original if row["path"].startswith("search")])
        (ws.repo.path / "search.v1-journal").write_bytes(b"left by a stopped program")
        output = subprocess.check_output(self.command(self.source, self.copy), timeout=90)
        receipt = json.loads(output)
        self.assertEqual((receipt["snapshots"], receipt["compared_with_expected"]), (4, False))
        self.assertEqual(original, backup.inventory(ws.repo))
        self.source.rename(self.root / "unavailable")
        destination = self.root / "restored"
        with self.assertRaisesRegex(Problem, "backup_mismatch"):
            backup.transfer(self.copy, destination, self.bin, "0" * 64)
        self.assertFalse(destination.exists())
        expected = receipt["inventory_sha256"]
        self.assertEqual(
            dict(receipt, compared_with_expected=True),
            backup.transfer(self.copy, destination, self.bin, expected),
        )
        self.copy.rename(self.root / "offline")
        restored = Workspace(destination, destination, self.bin)
        self.assertEqual(backup.inventory(restored.repo), original)
        qualify.verify_case(restored, request, case)

    def test_every_damaged_record_is_named_before_anything_is_copied(self):
        ws, request, case_record, _ = demo.demonstrate(self.root, self.bin, qualify.extend)
        repo = ws.repo
        state = repo.load()
        self.assertEqual(integrity.damage(repo, state), [])
        (case,) = repo.path.glob("cases/*.zip")
        result = self.pinned_result(ws, case_record["pin"]) / "replay.json"
        (data, *_) = integrity.datasets(repo, state)
        victims = [
            case,
            result,
            next(repo.path.glob("maps/*")),
            repo.path / "annotations/1.json",
            next(data["directory"].glob("sources/*")),
            next(data["directory"].glob("ledger/**/session-frames.bin")),
            repo.path / "snapshots" / request["snapshot"],
            next(repo.path.glob("datasets/*/descriptor.json")),
            next(repo.path.glob("replay-jobs/*/" + "?" * 64 + ".json")),
        ]
        for path in victims:
            raw = path.read_bytes()
            name = path.relative_to(repo.path).as_posix()
            for harm in (Path.unlink, flip):
                if harm is Path.unlink and path.parent.parent.name == "replay-jobs":
                    continue  # An envelope can be submitted again. Only a false one misleads.
                with self.subTest(item=name, harm=harm.__name__):
                    harm(path)
                    with self.assertRaises(Problem) as refused:
                        backup.transfer(self.source, self.copy, self.bin)
                    path.write_bytes(raw)
                    self.assertEqual(refused.exception.code, "evidence_damaged")
                    items = [row["item"] for row in refused.exception.details["items"]]
                    self.assertTrue(
                        any(name == i or name.startswith(i + "/") for i in items), items
                    )
                    self.assertFalse(self.copy.exists())
        self.assertEqual(integrity.damage(repo, state), [])

    def test_the_copy_is_checked_and_not_only_what_it_was_made_from(self):
        """Somebody could show whole evidence for the check, and other files for the copy."""
        ws, *_ = demo.demonstrate(self.root, self.bin)
        flip(next(ws.repo.path.glob("cases/*.zip")))
        check, asked = integrity.examine, []

        def examine(repo, state):
            asked.append(repo.path)
            return check(repo, state) if repo.path != ws.repo.path else ([], [])

        with patch.object(integrity, "examine", examine):
            with self.assertRaisesRegex(Problem, "evidence_damaged"):
                backup.transfer(self.source, self.copy, self.bin)
        self.assertEqual(asked, [ws.repo.path, self.copy / "investigation"])
        self.assertFalse((self.copy / "investigation/current").exists())

    def test_damaged_work_of_people_that_nothing_uses_is_copied_as_it_is(self):
        ws, *_ = demo.demonstrate(self.root, self.bin)
        repo = ws.repo
        pin = repo.load()["current_snapshot"]
        node = ws.call("topology", dict(snapshot=pin))["nodes"][0]["id"]
        for name in ("Old name", "New name"):
            label = dict(name=name, roles=[], aliases=[], endpoint=node)
            pin = ws.call("annotate", dict(snapshot=pin, labels=[label], assets=[]))["snapshot"]
        used = int(repo.record("snapshots", pin)["analysis"]["annotation_revision"])
        old = repo.path / f"annotations/{used - 1}.json"
        flip(old)
        with self.assertRaisesRegex(Problem, "evidence_damaged"):
            backup.transfer(self.source, self.copy, self.bin)
        state = repo.load()
        before = [key for key in state["snapshots"] if key != pin]
        lost = [
            key
            for key in before
            if repo.record("snapshots", key)["analysis"]["annotation_revision"] == str(used - 1)
        ]
        ws.call("discard-snapshots", dict(snapshots=lost))
        receipt = backup.transfer(self.source, self.copy, self.bin)
        damaged = [row["item"] for row in receipt["unused_damaged"]]
        self.assertEqual(damaged, [f"annotations/{old.name}"])
        self.assertEqual(
            (self.copy / f"investigation/annotations/{old.name}").read_bytes(), old.read_bytes()
        )

    def test_a_released_pin_no_longer_holds_its_result(self):
        ws, _, case, _ = demo.demonstrate(self.root, self.bin, qualify.extend)
        key = self.pinned_result(ws, case["pin"]).name
        ws.call("release", dict(pin=case["pin"]))
        snapshot = ws.repo.load()["current_snapshot"]
        self.assertEqual(ws.call("evict-job", dict(snapshot=snapshot, key=key))["holders"], [])
        self.assertEqual(integrity.damage(ws.repo), [])

    def test_no_clobber_and_no_publication_on_failed_rebuild(self):
        ws, *_ = demo.demonstrate(self.root, self.bin)
        with self.assertRaisesRegex(Problem, "invalid_path"):
            backup.transfer(self.source, self.source / "sub", self.bin)
        with patch.object(backup.views, "restage", side_effect=OSError), self.assertRaises(OSError):
            backup.transfer(self.source, self.copy, self.bin)
        self.assertFalse((self.copy / "investigation/current").exists())
        with self.assertRaises(FileExistsError):
            backup.transfer(self.source, self.copy, self.bin)
        self.assertFalse((self.source / OWNER).exists())

    def test_marker_names_a_dead_owner_and_a_stopped_backup_releases_it(self):
        demo.demonstrate(self.root, self.bin)
        with ownership(self.source), self.assertRaisesRegex(WorkspaceBusy, str(os.getpid())):
            backup.transfer(self.source, self.copy, self.bin)
        ended = subprocess.Popen(["true"])
        ended.wait()
        marker = self.source / OWNER
        marker.write_text(str(ended.pid))
        failed = subprocess.run(
            self.command(self.source, self.copy), capture_output=True, timeout=30, check=False
        )
        self.assertEqual(failed.returncode, 1)
        self.assertIn(b"has ended", failed.stderr)
        self.assertTrue(marker.exists())
        marker.unlink()
        for number in (signal.SIGTERM, signal.SIGHUP):
            if signal.getsignal(number) == signal.SIG_IGN:
                continue  # nohup started these tests, and a backup keeps it ignored.
            child = subprocess.Popen(
                self.command(self.source, self.copy), stderr=subprocess.PIPE, cwd=ROOT
            )
            while not marker.exists():
                self.assertIsNone(child.poll())
                time.sleep(0.001)
            child.send_signal(number)
            _, error = child.communicate(timeout=30)
            self.assertEqual((child.returncode, b"interrupted" in error), (1, True), error)
            self.assertFalse(marker.exists())
            self.assertFalse((self.copy / "investigation/current").exists())

    def test_a_stop_request_while_taking_the_workspace_releases_it(self):
        # A shell that starts these tests in the background makes them ignore it.
        before = signal.signal(signal.SIGINT, signal.default_int_handler)
        self.addCleanup(signal.signal, signal.SIGINT, before)

        def interrupted(root):
            path = take(root)
            signal.raise_signal(signal.SIGINT)
            return path

        with patch.object(storage, "take", interrupted), self.assertRaises(KeyboardInterrupt):
            with ownership(self.root):
                self.fail("the request to stop was lost")
        self.assertFalse((self.root / OWNER).exists())


if __name__ == "__main__":
    unittest.main()
