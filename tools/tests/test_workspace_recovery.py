"""Kill the owner of a workspace at every step, and use the workspace again."""

import errno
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
from tools.desktop.investigation import integrity, recovery, repository
from tools.desktop.investigation.common import MIB, Native, Problem, read, seal
from tools.desktop.server import Manager
from tools.desktop.storage import OWNER, WorkspaceBusy, census, ownership, take
from tools.tests import ROOT
from tools.tests.captures import Plant, Site

POSIX = unittest.skipUnless(os.name == "posix", "locks and signals of POSIX")

# Run one command, and kill this process when it reaches the named step for the nth time.
KILLED = """
import os, signal, sys
from pathlib import Path
from tools.desktop import workspace
from tools.desktop.investigation import common, health, jobs, repair, repository, row_index
module, name, nth, when = sys.argv.pop(1).split(":")
modules = (common, health, jobs, repair, repository, row_index)
module = {m.__name__.rpartition(".")[2]: m for m in modules}[module]
left = int(nth)
for part in name.split(".")[:-1]:
    module = getattr(module, part)
name = name.rpartition(".")[2]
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

    def refused(self, operation, request):
        done = subprocess.run(
            [
                *self.command(sys.executable, "-B", "-m", "tools.desktop.workspace"),
                operation,
                json.dumps(request),
            ],
            cwd=ROOT,
            capture_output=True,
            timeout=60,
        )
        self.assertEqual((done.returncode, done.stdout), (1, b""))
        return json.loads(done.stderr)

    def search(self):
        return dict(snapshot=self.repo.load()["current_snapshot"], mode="complete")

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
            "repository:ingest_capture:1:after",
            "repository:_publish:1:before",
            "common:os.link:1:before",  # The description is written, but has no name yet.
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

    def test_a_kill_leaves_the_name_of_a_capture_free_or_taken(self):
        """The record of names becomes valid with the state it belongs to, never before or after."""
        for step, taken in (
            ("common:os.link:2:before", False),  # The record of names is written.
            ("common:os.link:2:after", False),
            ("common:os.link:3:after", False),  # The state that cites it is sealed.
            ("repository:publish_state:1:before", False),
            ("repository:publish_state:1:after", True),
        ):
            with self.subTest(step=step):
                self.setUp()
                two = self.site.sources / "two.pcap"
                self.cli("import", dict(path="one.pcap"))
                two.write_bytes(capture(2))
                self.killed(step, "import", dict(path="two.pcap"))
                two.write_bytes(capture(3))
                request = dict(path="two.pcap", capture_point="other")
                if taken:
                    self.assertEqual(self.refused("import", request)["field"], "object_version")
                    two.write_bytes(capture(2))
                self.assertTrue(self.cli("import", request)["changed"])
                # Only what the last two states cite is left.
                states = [read(path) for path in self.repo.path.glob("manifests/*")]
                left = {path.name for path in self.repo.path.glob("identities/*")}
                self.assertEqual(left, {state["identities"] for state in states})
                self.assertEqual(len(self.repo.identities(self.repo.load())), 2)
                self.assertEqual(integrity.damage(self.repo), [])

    def test_a_killed_search_is_finished_by_the_next_one(self):
        self.cli("import", dict(path="one.pcap", capture_point="tap"))
        request = dict(snapshot=self.cli("refresh")["snapshot"], mode="complete")
        self.killed("row_index:case_writer.rows:1:before", "search-transactions", request)
        work = self.repo.path / "replay-work"
        self.assertEqual(len(list(work.iterdir())), 1)
        result = self.cli("search-transactions", request)
        self.assertEqual((result["coverage"], len(result["rows"])), ("complete", 5))
        # The search had no record of what it was doing.
        self.assertEqual(self.cli("status")["recovery"]["interrupted_replays"], 0)
        self.assertEqual(list(work.iterdir()), [])
        # Whoever opens a row has one.
        request = dict(snapshot=request["snapshot"], key=result["rows"][0]["analysis_key"])
        self.killed("jobs:census:2:before", "open-job", request)
        self.assertEqual(len(list(work.iterdir())), 1)
        self.assertEqual(self.cli("open-job", request)["state"], "complete")
        self.assertEqual(self.cli("status")["recovery"]["interrupted_replays"], 1)
        self.assertEqual(list(work.iterdir()), [])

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

    def test_the_next_command_tidies_up_after_a_power_failure(self):
        self.cli("import", dict(path="one.pcap", capture_point="tap"))
        orphan = self.repo.path / "work" / ("c" * 64)
        orphan.mkdir()
        (self.root / OWNER).touch()
        receipt = self.cli("status")["recovery"]
        self.assertEqual((receipt["ended_process"], receipt["imports"]), (None, 1))
        self.assertFalse(orphan.exists())
        self.assertFalse((self.root / OWNER).exists())

    def grown(self):
        """Two published imports and a snapshot of both."""
        for name, value in (("one", 1), ("two", 2)):
            (self.site.sources / f"{name}.pcap").write_bytes(capture(value))
            self.cli("import", dict(path=f"{name}.pcap", capture_point="tap"))
        self.cli("refresh")

    def test_recovery_leaves_a_damaged_workspace_alone(self):
        self.grown()
        (self.repo.path / "work" / ("c" * 64)).mkdir()
        (self.repo.path / "tmpab12cd_9").mkdir()
        state = self.repo.load()
        descriptor = self.repo.path / "datasets" / min(state["inputs"].values()) / "descriptor.json"
        manifest = self.repo.path / "manifests" / repository.state_name(state)
        for path in (self.repo.pointer, manifest, descriptor):
            good = path.read_bytes()
            for bad in (b"", b"{", b"{}", b"[]", b"\0" * 9, good[: len(good) // 2]):
                with self.subTest(path=path.name, bad=bad[:9]):
                    path.write_bytes(bad)
                    before = census(self.repo.path).files
                    before.pop(self.repo.path / recovery.RECEIPT, None)
                    owner = storage.Owner(self.root / OWNER, None, 1)
                    recovery.after(owner, self.repo)
                    self.assertEqual(owner.ended, 1)
                    refused = recovery.last(self.repo)["refused"]
                    expected = "input_damaged" if path == descriptor else "identity_mismatch"
                    self.assertEqual(refused["error"], expected)
                    after = census(self.repo.path).files
                    after.pop(self.repo.path / recovery.RECEIPT)
                    self.assertEqual(after, before)
            path.write_bytes(good)
        recovery.after(owner, self.repo)
        self.assertIsNone(owner.ended)
        self.assertEqual(recovery.last(self.repo)["removed"], 2)

    def test_a_workspace_that_lost_its_pointer_is_not_an_empty_one(self):
        self.grown()
        kept = {p for p in census(self.repo.path).files if p != self.repo.pointer}
        pointer = self.repo.pointer.read_bytes()
        self.killed("row_index:case_writer.rows:1:before", "search-transactions", self.search())
        self.repo.pointer.unlink()
        for operation, request in (
            ("status", {}),
            ("init", {}),
            ("import", dict(path="one.pcap", capture_point="tap")),
            ("discard-snapshots", dict(snapshots=[])),
        ):
            with self.subTest(operation=operation):
                error = self.refused(operation, request)
                self.assertEqual(
                    (error["error"], error["artifact"]), ("missing_manifest", "current")
                )
                self.assertLessEqual(kept, set(census(self.repo.path).files))
        # The answer names the state to put back.
        (newest,) = error["newest"]
        self.repo.pointer.write_text(json.dumps(dict(manifest=newest)))
        self.assertEqual(json.loads(self.repo.pointer.read_bytes()), json.loads(pointer))
        self.assertIsNone(self.cli("status")["recovery"]["refused"])
        self.assertEqual(integrity.damage(self.repo), [])

    def test_a_first_import_that_was_never_published_is_finished_or_forgotten(self):
        request = dict(path="one.pcap", capture_point="tap")
        with patch.object(self.repo, "before_publish", side_effect=OSError("stopped")):
            with self.assertRaises(Problem):
                self.site.call("import", request)
        self.assertEqual(self.repo.load()["inputs"], {})
        self.assertTrue(self.site.call("import", request)["changed"])
        self.repo.pointer.unlink()
        state = self.repo.load()
        self.assertEqual((state["revision"], len(state["inputs"])), (1, 1))
        self.assertEqual(self.repo.unused(state), [])
        recovery.recover(self.repo, 1)
        self.assertEqual(self.repo.published(), state)

    def test_whoever_takes_the_workspace_over_leaves_it_tidy(self):
        self.grown()
        request = dict(path="three.pcap", capture_point="tap")
        (self.site.sources / "three.pcap").write_bytes(capture(3))
        # A backup tidies up. Damage from the kill would refuse it otherwise.
        self.killed("common:os.link:1:before", "import", request)
        copy = self.site.root / "copy"
        done = subprocess.run(
            [sys.executable, "-B", "-m", "tools.desktop.backup", self.root, copy]
            + self.command()[-2:],
            cwd=ROOT,
            capture_output=True,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.cli("status")["recovery"]["imports"], 1)
        self.assertFalse((self.root / OWNER).exists())
        # One that never looks at the investigation hands the work on.
        self.killed("common:os.link:1:before", "import", request)
        Manager(self.site.sources, self.root).close()
        self.assertTrue((self.root / OWNER).exists())
        self.assertEqual(self.cli("status")["recovery"]["imports"], 1)
        self.assertEqual(self.repo.unused(self.repo.load()), [])
        self.assertFalse((self.root / OWNER).exists())

    def test_a_filesystem_without_links_or_locks_still_works(self):
        request = dict(path="one.pcap", capture_point="tap")
        with (
            patch("os.link", side_effect=OSError(errno.EPERM, "no links")),
            patch("fcntl.flock", side_effect=OSError(errno.ENOLCK, "no locks")),
            ownership(self.root) as owner,
        ):
            self.assertIsNone(owner.ended)
            self.assertTrue(self.site.call("import", request)["changed"])
            self.site.call("refresh", {})
            with self.assertRaises(WorkspaceBusy):
                take(self.root)
        self.assertFalse((self.root / OWNER).exists())
        self.assertEqual(integrity.damage(self.repo), [])
        self.assertEqual([p for p in census(self.root).files if p.suffix == ".next"], [])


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
        # Nobody tidied up yet, so the next owner hears of it too.
        with ownership(self.root) as owner:
            self.assertEqual(owner.ended, pid)
            owner.ended = None
        self.assertFalse((self.root / OWNER).exists())
        with ownership(self.root) as owner:
            self.assertIsNone(owner.ended)

    def test_an_owner_leaves_the_marker_of_another_one(self):
        first = take(self.root)
        (self.root / OWNER).unlink()  # By hand, although the owner still runs.
        second = take(self.root)
        first.release()
        with self.assertRaises(WorkspaceBusy):
            take(self.root)
        second.release()
        self.assertFalse((self.root / OWNER).exists())

    def test_a_program_of_a_killed_owner_still_holds_the_workspace(self):
        child, pid = self.start(
            "work = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'],"
            " **inherited())\nprint(work.pid, flush=True)\ntime.sleep(60)\n"
        )
        self.addCleanup(lambda: _end(pid))
        child.kill()
        child.wait()
        with patch.object(storage, "ENDING", 0.1):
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

    def test_what_a_killed_owner_started_may_take_a_moment_to_end(self):
        child, pid = self.start(
            "work = subprocess.Popen([sys.executable, '-c', 'import sys; sys.stdin.read()'],"
            " stdin=subprocess.PIPE, **inherited())\nprint(work.pid, flush=True)\ntime.sleep(60)\n"
        )
        self.addCleanup(lambda: _end(pid))
        os.kill(pid, signal.SIGSTOP)
        child.kill()
        child.wait()
        # On a busy computer it does not come to its end at once.
        later = threading.Timer(0.5, os.kill, (pid, signal.SIGCONT))
        later.start()
        self.addCleanup(later.join)
        with ownership(self.root) as owner:
            self.assertEqual(owner.ended, child.pid)

    @unittest.skipUnless(sys.platform == "linux", "only Linux says so")
    def test_nobody_has_asked_yet_how_the_killed_owner_ended(self):
        """Until then the system still has its number."""
        child, pid = self.start(
            "work = subprocess.Popen([sys.executable, '-c', 'import sys; sys.stdin.read()'],"
            " stdin=subprocess.PIPE, **inherited())\nprint(work.pid, flush=True)\ntime.sleep(60)\n"
        )
        self.addCleanup(lambda: _end(pid))
        os.kill(pid, signal.SIGSTOP)
        child.kill()
        os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOWAIT)
        os.kill(child.pid, 0)
        later = threading.Timer(0.5, os.kill, (pid, signal.SIGCONT))
        later.start()
        self.addCleanup(later.join)
        with ownership(self.root) as owner:
            self.assertEqual(owner.ended, child.pid)

    def test_a_request_to_stop_ends_the_wait_for_an_owner_that_ended(self):
        child, pid = self.start(
            "work = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'],"
            " **inherited())\nprint(work.pid, flush=True)\ntime.sleep(60)\n"
        )
        self.addCleanup(lambda: _end(pid))
        child.kill()
        child.wait()
        code = (
            "import signal, sys\n"
            "from tools.desktop import storage\n"
            "storage.ENDING = 600\n"
            "signal.signal(signal.SIGHUP, signal.SIG_IGN)\n"
            # A shell starts what runs in the background without it.
            "signal.signal(signal.SIGINT, signal.default_int_handler)\n"
            "storage.interruptible()\n"
            "real = storage.WorkspaceBusy\n"
            "class Busy(real):\n"
            "    def __init__(self, path):\n"
            "        super().__init__(path)\n"
            "        print('waits', flush=True)\n"
            "storage.WorkspaceBusy = Busy\n"
            f"with storage.ownership({str(self.root)!r}):\n    print('taken', flush=True)\n"
        )
        for stop in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(stop=stop.name):
                waits = subprocess.Popen(
                    [sys.executable, "-B", "-c", code],
                    cwd=ROOT,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                self.enterContext(waits)
                self.addCleanup(waits.kill)
                for _ in range(3):
                    self.assertEqual(waits.stdout.readline(), b"waits\n")
                # This one is ignored, like that of a closed terminal under nohup.
                waits.send_signal(signal.SIGHUP)
                for _ in range(20):
                    self.assertEqual(waits.stdout.readline(), b"waits\n")
                waits.send_signal(stop)
                output, errors = waits.communicate(timeout=60)
                self.assertNotIn(b"taken", output)
                self.assertIn(b"KeyboardInterrupt", errors)
        self.assertTrue((self.root / OWNER).exists())

    def test_markers_without_a_known_locked_owner_are_never_taken_over(self):
        marker = self.root / OWNER
        ended = subprocess.Popen(["true"])
        ended.wait()
        for content in ("\n", "x\nlocked\n", str(ended.pid), f"{ended.pid}\n"):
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

    def test_a_marker_that_a_power_failure_emptied_is_taken_over(self):
        marker = self.root / OWNER
        for content in (b"", bytes(12)):
            with self.subTest(content=content):
                marker.write_bytes(content)
                with ownership(self.root) as owner:
                    self.assertEqual(owner.ended, storage.UNKNOWN)
                # Nobody tidied up yet, so that is still due.
                with ownership(self.root) as owner:
                    self.assertEqual(owner.ended, storage.UNKNOWN)
                    owner.ended = None
                self.assertFalse(marker.exists())

    def test_an_empty_marker_that_somebody_locks_is_in_use(self):
        marker = self.root / OWNER
        with marker.open("wb") as held:
            storage.fcntl.flock(held, storage.fcntl.LOCK_EX)
            with self.assertRaisesRegex(WorkspaceBusy, "in use$"):
                take(self.root)
        self.assertEqual(marker.read_bytes(), b"")

    def test_an_empty_marker_that_an_earlier_version_is_writing_is_left_alone(self):
        marker = self.root / OWNER
        marker.touch()
        with patch.object(storage.time, "sleep", lambda _: marker.write_text("4242")):
            with self.assertRaises(WorkspaceBusy):
                take(self.root)
        self.assertEqual(marker.read_text(), "4242")

    def test_a_new_marker_can_be_taken_before_its_maker_locks_it(self):
        lock, others = storage._lock, []

        def late(path, fd, new):
            if new and not others:
                others.append(None)
                others.append(take(self.root))
            return lock(path, fd, new)

        with patch.object(storage, "_lock", late), self.assertRaises(WorkspaceBusy):
            take(self.root)
        with self.assertRaises(WorkspaceBusy):
            take(self.root)
        others[1].release()

    def test_only_one_of_many_takes_an_abandoned_workspace(self):
        ended = subprocess.Popen(["true"])
        ended.wait()
        before = dict(storage.Owner.held)
        for left in (f"{ended.pid}\nlocked\n", "", None) * 10:
            if left is not None:
                (self.root / OWNER).write_text(left)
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
