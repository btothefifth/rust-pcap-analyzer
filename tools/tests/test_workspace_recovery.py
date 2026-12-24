"""Kill the owner of a workspace at every step, and use the workspace again."""

import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.desktop import storage
from tools.desktop.investigation import integrity, recovery
from tools.desktop.investigation.common import MIB, Native, Problem, seal
from tools.desktop.storage import OWNER, WorkspaceBusy, census, ownership, take
from tools.tests import ROOT
from tools.tests.captures import Plant, Site

POSIX = unittest.skipUnless(os.name == "posix", "locks and signals of POSIX")

# Run one command, and kill this process when it reaches the named step for the nth time.
KILLED = """
import os, signal, sys
from pathlib import Path
from tools.desktop import workspace
from tools.desktop.investigation import common, jobs, repository
module, name, nth, when = sys.argv.pop(1).split(":")
module = {m.__name__.rpartition(".")[2]: m for m in (common, jobs, repository)}[module]
left = int(nth)
original = getattr(module, name)
def step(*args, **options):
    global left
    left -= 1
    if not left and when == "before":
        os.kill(os.getpid(), signal.SIGKILL)
    result = original(*args, **options)
    if not left:
        os.kill(os.getpid(), signal.SIGKILL)
    return result
setattr(module, name, step)
sys.exit(workspace.main())
"""


def capture(value=1):
    plant = Plant().connect("a")
    for n in range(5):
        plant.read("a", 100 + n, value)
    return plant.close("a").pcap()


@POSIX
class KilledOwner(unittest.TestCase):
    def setUp(self):
        self.site = Site(self, {})
        self.root = self.site.workspace.budget.root
        self.repo = self.site.workspace.repo
        (self.site.sources / "one.pcap").write_bytes(capture())

    def command(self, *arguments):
        return [
            *arguments,
            "--workspace",
            self.root,
            "--capture-root",
            self.site.sources,
            "--bin-dir",
            self.site.workspace.native.paths["pcap-index"].parent,
        ]

    def cli(self, operation, request=None):
        done = subprocess.run(
            [
                *self.command(sys.executable, "-B", "-m", "tools.desktop.workspace"),
                operation,
                json.dumps(request or {}),
            ],
            cwd=ROOT,
            capture_output=True,
            timeout=60,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout)

    def killed(self, step, operation, request):
        done = subprocess.run(
            [
                *self.command(sys.executable, "-B", "-c", KILLED, step),
                operation,
                json.dumps(request),
            ],
            cwd=ROOT,
            capture_output=True,
            timeout=60,
        )
        self.assertEqual(done.returncode, -signal.SIGKILL, (step, done.stderr))
        self.assertTrue((self.root / OWNER).exists())

    def test_an_import_killed_at_any_step_can_be_repeated(self):
        request = dict(path="one.pcap", capture_point="tap")
        steps = [
            "repository:inspect_file:2:after",  # The capture is copied.
            "repository:index:1:after",
            "repository:_publish:1:before",
            "common:sync:1:after",  # The description of the import is sealed.
            "repository:publish_state:1:before",  # Everything but the pointer is there.
            "repository:publish_state:1:after",  # The pointer is replaced.
        ]
        expected = None
        for step in steps:
            with self.subTest(step=step):
                self.setUp()
                self.killed(step, "import", request)
                self.cli("import", request)
                pin = self.cli("refresh")["snapshot"]
                result = self.cli(
                    "search-transactions", dict(snapshot=pin, mode="complete", page_size=10)
                )
                self.assertEqual(result["coverage"], "complete")
                expected = expected or result["rows"]
                self.assertEqual(result["rows"], expected)
                self.assertEqual(len(result["rows"]), 5)
                self.assertEqual(len(list((self.repo.path / "work").iterdir())), 1)
                self.assertEqual(self.repo.unused(self.repo.load()), [])
                self.assertEqual(integrity.damage(self.repo), [])
                receipt = self.cli("status")["recovery"]
                self.assertEqual(receipt["schema"], recovery.SCHEMA)
                self.assertIsNone(receipt["refused"])

    def test_a_killed_search_is_finished_by_the_next_one(self):
        self.cli("import", dict(path="one.pcap", capture_point="tap"))
        request = dict(snapshot=self.cli("refresh")["snapshot"], mode="complete")
        self.killed("jobs:census:2:before", "search-transactions", request)
        left = [p for p in (self.repo.path / "replay-work").iterdir()]
        self.assertEqual(len(left), 1)
        result = self.cli("search-transactions", request)
        self.assertEqual((result["coverage"], len(result["rows"])), ("complete", 5))
        self.assertEqual(self.cli("status")["recovery"]["interrupted_replays"], 1)
        self.assertEqual(list((self.repo.path / "replay-work").iterdir()), [])

    def test_recovery_removes_scratch_and_keeps_everything_published(self):
        self.cli("import", dict(path="one.pcap", capture_point="tap"))
        pin = self.cli("refresh")["snapshot"]
        kept = census(self.repo.path).files
        scratch = self.repo.path / "tmpab12cd_9"
        scratch.mkdir()
        (scratch / ("x." + "0" * 32 + ".next")).write_bytes(bytes(10))
        orphan = self.repo.path / "work" / ("c" * 64)
        orphan.mkdir()
        (orphan / "partial").write_bytes(bytes(1000))
        (self.repo.path / "manifests" / ("d" * 64 + "." + "1" * 32 + ".next")).write_bytes(b"{")
        receipt = recovery.recover(self.repo, 4242)
        self.assertEqual(
            {k: receipt[k] for k in ("ended_process", "imports", "removed", "bytes", "refused")},
            dict(ended_process=4242, imports=1, removed=3, bytes=1011, refused=None),
        )
        after = census(self.repo.path).files
        after.pop(self.repo.path / recovery.RECEIPT)
        self.assertEqual(after, kept)
        self.assertEqual(self.cli("query", dict(snapshot=pin))["pending"], [])

    def test_recovery_leaves_a_damaged_workspace_alone(self):
        self.cli("import", dict(path="one.pcap", capture_point="tap"))
        (descriptor,) = (self.repo.path / "datasets").glob("*/descriptor.json")
        descriptor.write_bytes(b"{}")
        orphan = self.repo.path / "work" / ("c" * 64)
        orphan.mkdir()
        receipt = recovery.recover(self.repo, 1)
        self.assertEqual(receipt["refused"]["error"], "identity_mismatch")
        self.assertTrue(orphan.is_dir())


@POSIX
class Ownership(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def start(self, body):
        code = (
            "import os, subprocess, sys, threading, time\n"
            "from tools.desktop.storage import inherited, take\n"
            f"owner = take({str(self.root)!r})\n{body}"
        )
        child = subprocess.Popen(
            [sys.executable, "-B", "-c", code], cwd=ROOT, stdout=subprocess.PIPE
        )
        self.addCleanup(child.stdout.close)
        self.addCleanup(child.wait)
        self.addCleanup(child.kill)
        return child, int(child.stdout.readline())

    def test_a_killed_owner_is_replaced_and_a_running_one_is_not(self):
        child, pid = self.start("print(os.getpid(), flush=True)\ntime.sleep(60)\n")
        with self.assertRaisesRegex(WorkspaceBusy, f"by process {pid}$"):
            take(self.root)
        child.kill()
        child.wait()
        with ownership(self.root) as owner:
            self.assertEqual(owner.ended, pid)
            with self.assertRaisesRegex(WorkspaceBusy, str(os.getpid())):
                take(self.root)
        self.assertFalse((self.root / OWNER).exists())
        with ownership(self.root) as owner:
            self.assertIsNone(owner.ended)

    def test_a_program_of_a_killed_owner_still_holds_the_workspace(self):
        child, pid = self.start(
            "work = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'],"
            " **inherited())\nprint(work.pid, flush=True)\ntime.sleep(60)\n"
        )
        self.addCleanup(lambda: _end(pid))
        child.kill()
        child.wait()
        with self.assertRaisesRegex(WorkspaceBusy, "still runs"):
            take(self.root)
        _end(pid)
        deadline = time.monotonic() + 10
        while True:
            try:
                take(self.root).release()
                break
            except WorkspaceBusy:
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.01)

    def test_markers_without_a_known_locked_owner_are_never_taken_over(self):
        marker = self.root / OWNER
        ended = subprocess.Popen(["true"])
        ended.wait()
        for content in ("", "x\nlocked\n", str(ended.pid), f"{ended.pid}\n"):
            with self.subTest(content=content):
                marker.write_text(content)
                with self.assertRaises(WorkspaceBusy):
                    take(self.root)
                self.assertEqual(marker.read_text(), content)
        marker.unlink()
        (self.root / "elsewhere").write_text(f"{ended.pid}\nlocked\n")
        marker.symlink_to(self.root / "elsewhere")
        with self.assertRaises(WorkspaceBusy):
            take(self.root)

    def test_only_one_of_many_takes_an_abandoned_workspace(self):
        ended = subprocess.Popen(["true"])
        ended.wait()
        before = dict(storage.Owner.held)
        for _ in range(20):
            (self.root / OWNER).write_text(f"{ended.pid}\nlocked\n")
            start, won = threading.Barrier(8), []

            def race(start=start, won=won):
                start.wait()
                try:
                    won.append(take(self.root))
                except WorkspaceBusy:
                    pass

            threads = [threading.Thread(target=race) for _ in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            self.assertEqual(len(won), 1)
            won[0].release()
            self.assertEqual(storage.Owner.held, before)


def _end(pid):
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


@POSIX
class PrivateFiles(unittest.TestCase):
    def test_other_users_cannot_read_a_workspace(self):
        previous = os.umask(0o022)
        self.addCleanup(os.umask, previous)
        site = Site(self, {})
        root = site.workspace.budget.root
        self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
        root.chmod(0o775)
        (site.sources / "one.pcap").write_bytes(capture())
        command = [
            sys.executable,
            "-B",
            "-m",
            "tools.desktop.workspace",
            "--workspace",
            root,
            "--capture-root",
            site.sources,
            "--bin-dir",
            site.workspace.native.paths["pcap-index"].parent,
        ]
        for request in (["import", '{"path":"one.pcap"}'], ["refresh"]):
            subprocess.run([*command, *request], cwd=ROOT, check=True, capture_output=True)
        self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
        found = [p for p in root.rglob("*") if p.stat().st_mode & 0o077]
        self.assertEqual(found, [])
        # The directory with the captures is not ours to change.
        self.assertEqual(stat.S_IMODE(site.sources.stat().st_mode), 0o755)


@POSIX
class Bounded(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.flag = threading.Event()
        self.native = Native(self.root, self.flag)

    def program(self, body):
        path = self.root / "pcap-index"
        path.write_text(f"#!{sys.executable} -S\nimport os, sys, time\n{body}")
        path.chmod(0o700)

    def refused(self, code, **options):
        started = time.monotonic()
        with self.assertRaises(Problem) as caught:
            self.native("pcap-index", **options)
        self.assertEqual(caught.exception.code, code)
        self.assertLess(time.monotonic() - started, 5)
        return caught.exception

    def test_endless_output_stops_at_the_limit(self):
        for stream in ("stdout", "stderr"):
            with self.subTest(stream=stream):
                self.program(f"while True: sys.{stream}.write('x' * 65536)")
                if stream == "stdout":
                    self.refused("document_bytes", limit=MIB)
                else:
                    # Errors are read and dropped, so that the program can still finish.
                    self.refused("native_timeout", seconds=0.5)

    def test_long_errors_do_not_block_a_good_answer(self):
        self.program("sys.stderr.write('x' * (1 << 20)); print('{}')")
        self.assertEqual(self.native("pcap-index"), {})
        self.program("print('[' + '1,' * 500 + '1]')")
        self.assertEqual(len(self.native("pcap-index", limit=1004)), 501)
        self.refused("document_bytes", limit=1003)

    def test_a_program_that_closed_its_output_is_still_watched(self):
        self.program("os.close(1); time.sleep(60)")
        self.refused("native_timeout", seconds=0.3)
        threading.Timer(0.2, self.flag.set).start()
        self.refused("import_cancelled")

    def test_one_deadline_covers_every_call_in_a_block(self):
        self.program("time.sleep(60)")
        with self.native.until(time.monotonic() + 0.3):
            self.refused("native_timeout", seconds=50)
            self.refused("native_timeout", seconds=50)
        self.program("print(1)")
        self.assertEqual(self.native("pcap-index"), 1)

    @unittest.skipUnless(sys.platform == "linux", "prlimit")
    def test_the_system_stops_a_program_that_takes_too_much_memory(self):
        self.program("time.sleep(0.2); print(len(bytes(3 << 30)))")
        self.assertEqual(self.native("pcap-index"), 3 << 30)
        self.program("time.sleep(0.2); print(len(bytes(5 << 30)))")
        self.assertEqual(self.refused("native_failure").action, "check_installation")

    def test_a_half_written_file_never_gets_the_name_of_a_sealed_one(self):
        path = self.root / ("a" * 64)
        with patch("os.link", side_effect=OSError("stopped")), self.assertRaises(OSError):
            seal(path, dict(a=1))
        self.assertEqual(list(self.root.iterdir()), [])
        seal(path, dict(a=1))
        seal(path, dict(a=1))
        with self.assertRaisesRegex(Problem, "identity_mismatch"):
            seal(path, dict(a=2))
        self.assertEqual([p.name for p in self.root.iterdir()], [path.name])


if __name__ == "__main__":
    unittest.main()
