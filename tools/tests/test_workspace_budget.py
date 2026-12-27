"""Logical admission/lifecycle proof with tiny retained evidence and real workers."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.product_fixtures import packet, pcap
from tools.desktop import storage
from tools.desktop.resources import ResourceGuard
from tools.desktop.server import Manager
from tools.desktop.storage import MIN_JOB_BUDGET, StorageDenied, WorkspaceBudget, census
from tools.research.adapters import container_normalize


class WorkspaceBudgetTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="pcap-admission-")
        self.root = Path(self.temp.name)
        self.captures = self.root / "captures"
        self.captures.mkdir()
        self.source = self.captures / "tiny.pcap"
        self.source.write_bytes(pcap([packet(b"x", "udp")]))
        self.managers = []

    def tearDown(self):
        for manager in self.managers:
            try:
                manager.close()
            except StorageDenied:
                pass
        self.temp.cleanup()

    def manager(self, limit=1024 * 1024):
        manager = Manager(self.captures, self.root / "workspace", disk_budget=limit)
        self.managers.append(manager)
        return manager

    def job(self, manager):
        job = "a" * 32
        (manager.workspace / "runs" / job).mkdir()
        (manager.path(job) / "job.json").write_text(json.dumps({"source": "tiny.pcap"}))
        return job

    def controlled_live_job(self, manager, before=""):
        """Only replace the process leaf; retain real Manager admission/lifecycle.

        The actual child announces readiness and blocks on an open stdin pipe.
        It cannot complete before cancellation owns and stops it. This tests the
        Manager seam, not analyzer decoding or a probabilistic startup interval.
        It runs `before` first.
        """
        real_popen = subprocess.Popen
        children = []

        def launch(command, **kwargs):
            options = dict(kwargs)
            options.update(stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            child = real_popen(
                [
                    sys.executable,
                    "-c",
                    before + 'import sys; sys.stdout.buffer.write(b"READY\\n'
                    '"); sys.stdout.buffer.flush(); sys.stdin.buffer.read(1)',
                ],
                **options,
            )
            children.append(child)
            return child

        with patch("tools.desktop.server.subprocess.Popen", side_effect=launch):
            job = manager.start("tiny.pcap", "container", "ics-full")["id"]
        child = manager.children[job]
        self.assertIs(child.process, children[0])

        def cleanup():
            if child.poll() is None:
                child.kill()
                child.wait(timeout=2)
            children[0].stdin.close()
            children[0].stdout.close()

        self.addCleanup(cleanup)
        # Force a wait at the previously flaky after-start cut. The child remains
        # blocked because this fixture retains the pipe's sole open writer.
        with self.assertRaises(subprocess.TimeoutExpired):
            child.wait(timeout=0)
        ready = threading.Event()
        observed = []

        def read_ready():
            observed.append(children[0].stdout.read(6))
            ready.set()

        reader = threading.Thread(target=read_ready, daemon=True)
        reader.start()
        self.assertTrue(ready.wait(5), "controlled child did not reach its blocking leaf")
        reader.join(1)
        self.assertFalse(reader.is_alive())
        self.assertEqual(observed, [b"READY\n"])
        with self.assertRaises(subprocess.TimeoutExpired):
            child.wait(timeout=0)
        self.assertIsNone(child.poll())
        return job

    def test_a_scratch_directory_may_vanish_while_the_workspace_is_measured(self):
        for name in ("kept", "scratch"):
            (self.root / name).mkdir()
            (self.root / name / "file").write_bytes(b"12")
        expected = census(self.root).files
        del expected[self.root / "scratch/file"]
        listed = os.scandir

        def scandir(path):
            if path == str(self.root / "scratch"):
                shutil.rmtree(path)
            return listed(path)

        with patch.object(storage.os, "scandir", scandir):
            self.assertEqual(census(self.root).files, expected)
        with self.assertRaises(FileNotFoundError):
            census(self.root / "scratch")

    def test_recursive_retention_exact_limit_and_one_over(self):
        root = self.root / "logical"
        (root / "old-job" / "research").mkdir(parents=True)
        (root / "old-job" / "research" / "raw").write_bytes(b"x" * 70000)
        owner = WorkspaceBudget(root, 80000)
        claim = owner.reserve(root / "new", 10000)
        self.assertEqual(owner.status()["admitted_peak_bytes"], "80000")
        with self.assertRaises(StorageDenied):
            owner.reserve(root / "over", 1)
        claim.release()
        with self.assertRaises(StorageDenied):
            owner.reserve(root / "over", 10001)
        self.assertEqual((root / "old-job" / "research" / "raw").stat().st_size, 70000)

    def test_nested_worker_monitor_sees_previous_escape(self):
        root = self.root / "guard"
        (root / "nested").mkdir(parents=True)
        (root / "nested" / "raw").write_bytes(b"x" * 70000)
        guard = ResourceGuard(root, 65536)
        guard.sample()
        self.assertEqual(guard.reason, "observed_workspace_disk_budget")
        self.assertEqual(guard.peak, 70000)

    def test_concurrent_reserved_writer_progress_and_rejection_at_barrier(self):
        root = self.root / "logical"
        root.mkdir()
        owner = WorkspaceBudget(root, 65536)
        admitted = threading.Event()
        finish = threading.Event()
        completed = threading.Event()
        errors = []

        def writer():
            try:
                claim = owner.reserve(root / "first", 40000)
                try:
                    admitted.set()
                    self.assertTrue(finish.wait(3))
                    (root / "first").write_bytes(b"x" * 40000)
                    completed.set()
                finally:
                    claim.release()
            except BaseException as error:
                errors.append(error)

        thread = threading.Thread(target=writer)
        thread.start()
        try:
            self.assertTrue(admitted.wait(3))
            with self.assertRaises(StorageDenied):
                owner.reserve(root / "second", 25537)
            claim = owner.reserve(root / "valid", 25536)
            (root / "valid").write_bytes(b"x" * 25536)
            claim.release()
            # The first claimant is still paused; valid concurrent writer progressed.
            self.assertFalse(completed.is_set())
            self.assertEqual(owner.status()["admitted_peak_bytes"], "65536")
        finally:
            finish.set()
            thread.join(3)
        self.assertFalse(errors)
        self.assertTrue(completed.is_set())
        self.assertEqual(census(root).bytes, 65536)

    def test_manager_writer_progress_while_other_admission_is_paused(self):
        manager = self.manager(65536)
        job = self.job(manager)
        ready = threading.Event()
        finish = threading.Event()
        results = []
        errors = []
        real = Path.open

        def pause(path, *args, **kwargs):
            if path.name == "stdout.bin" and threading.current_thread().name == "admitted-research":
                ready.set()
                self.assertTrue(finish.wait(3))
            return real(path, *args, **kwargs)

        def writer():
            try:
                results.append(manager.save_research(job, {"artifacts": {"stdout": b"x" * 40000}}))
            except BaseException as error:
                errors.append(error)

        with patch("pathlib.Path.open", pause):
            thread = threading.Thread(target=writer, name="admitted-research")
            thread.start()
            try:
                self.assertTrue(ready.wait(3))
                with self.assertRaises(StorageDenied):
                    manager.save_research(job, {"artifacts": {"stdout": b"x" * 26000}})
                valid = manager.save_research(job, {"artifacts": {"stdout": b"x" * 1000}})
                self.assertIn(valid["id"], [row["id"] for row in manager.list_research(job)])
                self.assertFalse(results)
            finally:
                finish.set()
                thread.join(3)
        self.assertFalse(errors)
        self.assertEqual(len(results), 1)
        self.assertEqual(len(manager.list_research(job)), 2)
        self.assertLessEqual(census(manager.workspace).bytes, 65536)

    def test_existing_nested_data_and_restart_deny_growth_preserve_evidence(self):
        manager = self.manager(65536)
        job = self.job(manager)
        accepted = []
        while True:
            try:
                accepted.append(
                    manager.save_research(
                        job, {"status": "PROBE", "artifacts": {"stdout": b"x" * 8192}}
                    )
                )
            except StorageDenied:
                break
        self.assertTrue(accepted)
        self.assertLessEqual(census(manager.workspace).bytes, 65536)
        retained = census(manager.workspace).bytes
        manager.close()
        self.managers.remove(manager)
        restarted = self.manager(65536)
        self.assertEqual(len(restarted.list_research(job)), len(accepted))
        with self.assertRaises(StorageDenied):
            restarted.save_research(job, {"artifacts": {"stdout": b"x" * 8192}})
        self.assertEqual(census(restarted.workspace).bytes, retained)

    def test_invalid_artifact_is_rejected_before_creating_directory(self):
        manager = self.manager()
        job = self.job(manager)
        before = census(manager.workspace)
        with self.assertRaises(ValueError):
            manager.save_research(job, {"artifacts": {"wrong": b"x"}})
        self.assertEqual(census(manager.workspace), before)

    def test_partial_write_failure_is_retained_and_charged_after_release_and_restart(self):
        manager = self.manager(65536)
        job = self.job(manager)
        real = Path.open

        def fail_receipt(path, *args, **kwargs):
            if path.name == "receipt.json":
                raise OSError("injected publication failure")
            return real(path, *args, **kwargs)

        with patch("pathlib.Path.open", fail_receipt):
            with self.assertRaises(OSError):
                manager.save_research(job, {"artifacts": {"stdout": b"x" * 40000}})
        self.assertEqual(len(manager.budget.reservations), 0)
        self.assertEqual(len(list(manager.path(job).glob("research/*/stdout.bin"))), 1)
        self.assertGreaterEqual(census(manager.workspace).bytes, 40000)
        with self.assertRaises(StorageDenied):
            manager.save_research(job, {"artifacts": {"stdout": b"x" * 26000}})
        manager.close()
        self.managers.remove(manager)
        restarted = self.manager(65536)
        self.assertGreaterEqual(int(restarted.budget.status()["retained_bytes"]), 40000)
        with self.assertRaises(StorageDenied):
            restarted.save_research(job, {"artifacts": {"stdout": b"x" * 26000}})

    def test_retained_entry_and_job_cardinality_denies_without_deletion(self):
        root = self.root / "bounded"
        root.mkdir()
        for i in range(8):
            (root / str(i)).write_bytes(b"")
        owner = WorkspaceBudget(root, 65536, max_entries=8)
        with self.assertRaises(StorageDenied):
            owner.reserve(root / "new", 0)
        self.assertEqual(len(list(root.iterdir())), 8)
        manager = self.manager()
        self.job(manager)
        for i in range(127):
            (manager.workspace / "runs" / f"{i:032x}").mkdir(exist_ok=True)
        with patch("tools.desktop.server.subprocess.Popen") as launch:
            with self.assertRaises(StorageDenied):
                manager.start("tiny.pcap", "container", "ics-full")
        launch.assert_not_called()

    def test_job_minimum_exact_boundary_and_repeated_real_progress(self):
        manager = self.manager(MIN_JOB_BUDGET + 131072)
        # Independent old retained file uses the remaining headroom down to exact minimum.
        old = manager.workspace / "old.bin"
        old.write_bytes(b"x" * (manager.budget.available() - MIN_JOB_BUDGET))
        status = manager.start("tiny.pcap", "container", "ics-full")
        job = status["id"]
        self.assertEqual(
            json.loads((manager.path(job) / "job.json").read_text())["disk_budget"],
            str(MIN_JOB_BUDGET),
        )
        proc = manager.children[job]
        self.assertEqual(proc.wait(timeout=10), 0)
        self.assertEqual(manager.status(job)["state"], "complete")
        self.assertEqual(len(manager.budget.reservations), 0)
        before = census(manager.workspace)
        with patch("tools.desktop.server.subprocess.Popen") as launch:
            with self.assertRaises(StorageDenied):
                manager.start("tiny.pcap", "container", "ics-full")
        launch.assert_not_called()
        self.assertEqual(census(manager.workspace), before)

    def test_real_worker_retention_and_second_job_reuse_available_space(self):
        manager = self.manager(2 * 1024 * 1024)
        first = manager.start("tiny.pcap", "container", "ics-full")["id"]
        self.assertEqual(manager.children[first].wait(timeout=10), 0)
        manager.status(first)
        retained = census(manager.workspace).bytes
        second = manager.start("tiny.pcap", "container", "ics-full")["id"]
        self.assertEqual(
            json.loads((manager.path(second) / "job.json").read_text())["disk_budget"],
            str(2 * 1024 * 1024 - retained),
        )
        self.assertEqual(manager.children[second].wait(timeout=10), 0)
        self.assertEqual(manager.status(second)["state"], "complete")
        self.assertTrue((manager.path(first) / "events.ndjson").is_file())
        self.assertLessEqual(census(manager.workspace).bytes, manager.disk_budget)

    def test_a_run_gives_its_space_back_when_it_ends(self):
        """Also if nobody asks for its state, and if it could not say how it ended."""
        manager = self.manager()

        def ended():
            deadline = time.monotonic() + 10
            while manager.budget.reservations and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertFalse(manager.budget.reservations)

        def state(job):
            return json.loads((manager.path(job) / "state.json").read_text())["state"]

        job = manager.start("tiny.pcap", "container", "ics-full")["id"]
        ended()
        self.assertEqual(state(job), "complete")
        manager.budget.reserve(manager.workspace / "other", 900_000).release()
        job = self.controlled_live_job(manager)
        self.assertTrue(manager.budget.reservations)
        manager.children[job].kill()
        ended()
        self.assertEqual(state(job), "failed")

    def state(self, manager, job):
        return json.loads((manager.path(job) / "state.json").read_text())["state"]

    def outlived(self, manager):
        """A run with a program that goes on after it, and only a kill stops, and what it writes."""
        log = self.root / "log"
        log.unlink(missing_ok=True)
        code = f"""if True:
            import signal
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            while True: open({str(log)!r}, 'ab', 0).write(b'x')
        """
        code = f"import subprocess, sys; subprocess.Popen([sys.executable, '-c', {code!r}])\n"
        job = self.controlled_live_job(manager, code)
        deadline = time.monotonic() + 10
        while not log.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        return job, log

    @unittest.skipUnless(os.name == "posix", "needs process groups")
    def test_a_program_that_outlives_its_run_writes_nothing_into_the_space_given_back(self):
        manager = self.manager()
        job, log = self.outlived(manager)
        released, sizes = manager.claims[job].release, []

        def release():
            sizes.append((log.stat().st_size, self.state(manager, job)))
            released()

        with patch.object(manager.claims[job], "release", release):
            manager.children[job].process.kill()
            manager.watchers[0].join(10)
        time.sleep(0.1)
        self.assertEqual(sizes, [(log.stat().st_size, "failed")])
        self.assertFalse(manager.budget.reservations)

    @unittest.skipUnless(os.name == "posix", "needs process groups")
    def test_a_run_is_called_cancelled_when_nothing_of_it_is_left(self):
        manager = self.manager()
        job, log = self.outlived(manager)
        real, sizes = __import__("tools.desktop.server", fromlist=["state"]).state, []

        def write(path, value):
            sizes.append((log.stat().st_size, value["state"]))
            real(path, value)

        with patch("tools.desktop.server.state", side_effect=write):
            manager.cancel(job)
        time.sleep(0.1)
        self.assertEqual(sizes, [(log.stat().st_size, "cancelled")])

    @unittest.skipUnless(os.name == "posix", "needs process groups")
    def test_the_space_stays_reserved_while_something_of_the_run_is_left(self):
        manager = self.manager()
        job, log = self.outlived(manager)
        with (
            patch("tools.desktop.run_process.os.killpg", side_effect=PermissionError),
            # Another system says the same if only ended processes are left.
            patch("tools.desktop.run_process.sys.platform", "linux"),
        ):
            manager.children[job].process.kill()
            manager.watchers[0].join(2.5)
            self.assertTrue(manager.budget.reservations)
            self.assertEqual(manager.status(job)["state"], "failed")
            # Whoever asks does not wait for it.
            before = time.monotonic()
            self.assertEqual(len(manager.jobs()), 1)
            self.assertLess(time.monotonic() - before, 1)
            self.assertTrue(manager.budget.reservations)
        # Nobody has to ask for its state afterwards.
        os.killpg(manager.children[job].pid, 9)
        manager.watchers[0].join(10)
        self.assertFalse(manager.budget.reservations)

    @unittest.skipUnless(hasattr(os, "waitid"), "needs a way to wait without taking note")
    def test_a_group_is_stopped_before_its_number_is_free(self):
        manager = self.manager()
        with patch.object(manager, "_watch"):
            job = self.controlled_live_job(manager)
        proc, seen, kill = manager.children[job], [], os.killpg
        proc.process.kill()

        def stops(pid, number):
            seen.append((number, proc.returncode))
            kill(pid, number)

        with patch("tools.desktop.run_process.os.killpg", side_effect=stops):
            proc.wait(10)
            self.assertTrue(proc.cleared())
        self.assertEqual(seen, [(9, None), (0, -9)])

    def test_whoever_gives_the_space_back_first_notes_how_the_run_ended(self):
        manager = self.manager()
        with patch.object(manager, "_watch"):
            job = self.controlled_live_job(manager)
        manager.children[job].kill()
        manager.children[job].wait(10)
        self.assertEqual(self.state(manager, job), "queued")
        second = manager.start("tiny.pcap", "container", "ics-full")["id"]
        self.assertEqual(self.state(manager, job), "failed")
        self.assertNotIn(job, manager.claims)
        manager.children[second].wait(10)

    def test_a_run_that_nobody_can_watch_is_stopped(self):
        manager = self.manager()
        real = subprocess.Popen
        waits = [sys.executable, "-c", "import time; time.sleep(60)"]
        with (
            patch(
                "tools.desktop.server.subprocess.Popen",
                lambda command, **options: real(waits, **options),
            ),
            patch("tools.desktop.server.threading.Thread.start", side_effect=RuntimeError),
            self.assertRaisesRegex(OSError, "thread"),
        ):
            manager.start("tiny.pcap", "container", "ics-full")
        ((job, proc),) = manager.children.items()
        self.assertIsNotNone(proc.poll())
        self.assertFalse(manager.budget.reservations)
        self.assertEqual(manager.status(job)["state"], "failed")
        manager.start("tiny.pcap", "container", "ics-full")

    def test_a_damaged_state_stops_nothing_else(self):
        name = '{"state": "complete", "source_name": "\\ud800"}'
        for damaged in ("[]", "{}", '{"state": []}', '{"state": "\\ud800"}', name, "{", ""):
            with self.subTest(state=damaged):
                manager = self.manager()
                job = self.controlled_live_job(manager)
                (manager.path(job) / "state.json").write_text(damaged)
                manager.children[job].kill()
                manager.watchers[0].join(10)
                self.assertFalse(manager.budget.reservations)
                self.assertNotIn(job, [row["id"] for row in manager.jobs()])
                with self.assertRaises(ValueError):
                    manager.status(job)
                # The next one starts, also while the damaged one is there, and is stopped.
                live = self.controlled_live_job(manager)
                (manager.path(live) / "state.json").write_text(damaged)
                manager.close()
                self.assertIsNotNone(manager.children[live].poll())

    def test_a_run_that_ends_just_before_it_is_killed_is_cancelled(self):
        manager = self.manager()
        job = self.controlled_live_job(manager)
        proc, wait = manager.children[job], manager.children[job].wait

        def late(timeout):
            wait(timeout=timeout)
            proc.wait = wait
            raise subprocess.TimeoutExpired("worker", timeout)

        proc.wait = late
        self.assertEqual(manager.cancel(job)["state"], "cancelled")
        self.assertFalse(manager.budget.reservations)

    def test_a_cancelled_run_is_left_to_whoever_cancels_it(self):
        """The thread that waits for the end would call it failed."""
        manager = self.manager()
        job = self.controlled_live_job(manager)
        proc, wait = manager.children[job], manager.children[job].wait
        (watcher,) = manager.watchers
        path, seen = manager.path(job) / "state.json", []

        def ended(timeout):
            code = wait(timeout=timeout)
            watcher.join(10)
            seen.append((watcher.is_alive(), json.loads(path.read_text())["state"]))
            return code

        before = json.loads(path.read_text())["state"]
        proc.wait = ended
        self.assertEqual(manager.cancel(job)["state"], "cancelled")
        self.assertEqual(seen, [(False, before)])
        self.assertFalse(manager.budget.reservations)

    def test_closing_waits_for_the_threads_that_note_the_end_of_a_run(self):
        manager = self.manager()
        job = self.controlled_live_job(manager)
        slow = threading.Thread(target=time.sleep, args=(0.3,))
        slow.start()
        manager.watchers.append(slow)
        manager.children[job].kill()
        manager.close()
        self.assertFalse([one for one in manager.watchers if one.is_alive()])

    def test_the_newest_runs_are_listed_first(self):
        manager = self.manager()
        runs = manager.workspace / "runs"

        def add(name, started=None, *, noted=True, written=None):
            (runs / name).mkdir()
            (runs / name / "state.json").write_text(json.dumps(dict(id=name, state="complete")))
            document = runs / name / "job.json"
            note = dict(started_ns=str(started)) if noted else {}
            document.write_text(json.dumps(dict(source="tiny.pcap") | note))
            if written is not None:
                os.utime(document, ns=(written, written))
            return name

        hour = 3600 * 10**9
        now = time.time_ns() - 200 * hour
        for n in range(105):
            add(f"{n + 1000:032x}", now + n * hour)
        # Names say nothing about the time.
        newest = add("0" * 32, now + 110 * hour)
        # An earlier version did not note the time, and a file can be damaged or gone.
        old = add("1" * 32, noted=False, written=now + 109 * hour)
        damaged = add("2" * 32, written=now)
        (runs / damaged / "job.json").write_text("[1")
        os.utime(runs / damaged / "job.json", ns=(now + 108 * hour,) * 2)
        wrong = add("3" * 32, "yesterday", written=now + 107 * hour)
        bare = add("4" * 32, now)
        (runs / bare / "job.json").unlink()
        os.utime(runs / bare, ns=(now + 106 * hour,) * 2)
        found = [row["id"] for row in manager.jobs()]
        self.assertEqual(found[:6], [newest, old, damaged, wrong, bare, f"{1104:032x}"])
        self.assertEqual(len(found), 100)
        started = manager.start("tiny.pcap", "container", "ics-full")["id"]
        self.assertEqual(manager.jobs()[0]["id"], started)

    def test_terminal_label_keeps_claim_until_physical_exit(self):
        manager = self.manager()
        job = self.job(manager)
        (manager.path(job) / "state.json").write_text(json.dumps({"id": job, "state": "complete"}))
        claim = manager.budget.reserve(manager.path(job), manager.budget.available())
        manager.claims[job] = claim

        class Child:
            code = None

            def poll(self):
                return self.code

            def wait(self, timeout):
                raise subprocess.TimeoutExpired("owned worker", timeout)

            def cleared(self, seconds=2):
                return True

        child = Child()
        manager.children[job] = child
        with self.assertRaises(StorageDenied):
            manager.save_research(job, {"status": "PROBE"})
        self.assertTrue(claim.active)
        child.code = 0
        manager.save_research(job, {"status": "PROBE"})
        self.assertFalse(claim.active)

    def test_terminal_handoff_progresses_at_real_exit_without_retry(self):
        manager = self.manager()
        job = self.job(manager)
        (manager.path(job) / "state.json").write_text(json.dumps({"id": job, "state": "complete"}))
        claim = manager.budget.reserve(manager.path(job), manager.budget.available())
        manager.claims[job] = claim
        test = self

        class Child:
            code = None

            def poll(self):
                return self.code

            def wait(self, timeout):
                test.assertTrue(claim.active)
                self.code = 0
                return 0

            def cleared(self, seconds=2):
                return True

        manager.children[job] = Child()
        result = manager.save_research(job, {"status": "PROBE"})
        self.assertIn(result["id"], [row["id"] for row in manager.list_research(job)])
        self.assertFalse(claim.active)

    def test_child_launch_exception_reconciles_partial_metadata_base_exception_keeps_owner(self):
        manager = self.manager()
        with patch("tools.desktop.server.subprocess.Popen", side_effect=OSError("exec failed")):
            with self.assertRaises(OSError):
                manager.start("tiny.pcap", "container", "ics-full")
        self.assertFalse(manager.budget.reservations)
        self.assertEqual(len(list((manager.workspace / "runs").glob("*/job.json"))), 1)
        with patch("tools.desktop.server.subprocess.Popen", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                manager.start("tiny.pcap", "container", "ics-full")
        self.assertEqual(len(manager.budget.reservations), 1)
        with self.assertRaises(StorageDenied):
            manager.close()
        self.assertTrue(manager.owner.path.exists())
        # The fixture knows no process was created; production does not assume it.
        for claim in list(manager.budget.reservations):
            claim.release()
        manager.claims.clear()

    def test_failed_cleanup_preserves_owner_and_reservation(self):
        manager = self.manager()
        job = self.job(manager)
        claim = manager.budget.reserve(manager.path(job), 1000)
        manager.claims[job] = claim

        class Child:
            def poll(self):
                return None

        manager.children[job] = Child()
        with patch.object(manager, "cancel", side_effect=OSError("injected cleanup failure")):
            with self.assertRaises(OSError):
                manager.close()
        self.assertTrue(manager.owner.path.exists())
        self.assertTrue(claim.active)
        with self.assertRaises(FileExistsError):
            Manager(self.captures, manager.workspace, disk_budget=manager.disk_budget)
        manager.children.clear()
        claim.release()
        manager.claims.clear()

    def test_cancel_postexit_write_keeps_peak_then_next_job_progresses_before_caller_returns(self):
        manager = self.manager(1048576)
        first = self.controlled_live_job(manager)
        proc = manager.children[first]
        real_wait = proc.wait
        real_status = manager.status
        exited = threading.Event()
        publish_allowed = threading.Event()
        published = threading.Event()
        return_allowed = threading.Event()
        errors = []
        results = []

        def pause_wait(timeout):
            result = real_wait(timeout=timeout)
            exited.set()
            self.assertTrue(publish_allowed.wait(5))
            return result

        def pause_status(job):
            if threading.current_thread().name == "owned-cancel":
                published.set()
                self.assertTrue(return_allowed.wait(5))
            return real_status(job)

        def cancel():
            try:
                results.append(manager.cancel(first))
            except BaseException as error:
                errors.append(error)

        class NextChild:
            code = None
            returncode = None

            def poll(self):
                return self.code

            def wait(self):
                while self.code is None:
                    time.sleep(0.01)

            def cleared(self, seconds=2):
                return True

        child = NextChild()
        second = None

        def fill_admitted_job(command, **kwargs):
            folder = Path(command[3])
            effective = int(command[command.index("--disk-budget") + 1])
            (folder / "bounded-output").write_bytes(b"x" * (effective - census(folder).bytes))
            return child

        with (
            patch.object(proc, "wait", side_effect=pause_wait),
            patch.object(manager, "status", side_effect=pause_status),
            patch("tools.desktop.server.RunProcess", lambda process: process),
        ):
            thread = threading.Thread(target=cancel, name="owned-cancel")
            thread.start()
            try:
                self.assertTrue(exited.wait(5))
                self.assertIsNotNone(proc.poll())
                claim = manager.claims[first]
                self.assertTrue(claim.active)
                denied_child = NextChild()
                denied_child.code = 0
                denied_child.returncode = 0
                with patch(
                    "tools.desktop.server.subprocess.Popen", return_value=denied_child
                ) as launch:
                    with self.assertRaises(StorageDenied):
                        manager.start("tiny.pcap", "container", "ics-full")
                launch.assert_not_called()
                self.assertTrue(claim.active)
                self.assertEqual(manager.budget.status()["admitted_peak_bytes"], "1048576")
                publish_allowed.set()
                self.assertTrue(published.wait(5))
                self.assertTrue(thread.is_alive())
                self.assertFalse(claim.active)
                self.assertEqual(
                    json.loads((manager.path(first) / "state.json").read_text())["state"],
                    "cancelled",
                )
                with patch("tools.desktop.server.subprocess.Popen", side_effect=fill_admitted_job):
                    second = manager.start("tiny.pcap", "container", "ics-full")["id"]
                # Valid next job owns and physically fills the complete remaining
                # envelope while the cancellation caller is still paused.
                self.assertTrue(thread.is_alive())
                self.assertEqual(census(manager.workspace).bytes, 1048576)
                return_allowed.set()
                thread.join(5)
                self.assertFalse(errors)
                self.assertEqual(results[0]["state"], "cancelled")
                self.assertEqual(census(manager.workspace).bytes, 1048576)
            finally:
                publish_allowed.set()
                return_allowed.set()
                thread.join(5)
                if second is not None:
                    manager.children.pop(second)
                    manager.claims.pop(second).release()
                    child.code = 0
        self.assertFalse(manager.terminal_writers)

    def test_cancel_failed_terminal_publication_releases_only_after_failure(self):
        manager = self.manager()
        job = self.controlled_live_job(manager)
        real_state = __import__("tools.desktop.server", fromlist=["state"]).state
        claim = manager.claims[job]
        observed = []

        def fail_terminal(path, value):
            if value.get("state") == "cancelled":
                observed.append((claim.active, job in manager.terminal_writers))
                raise OSError("terminal publication rejected")
            return real_state(path, value)

        with patch("tools.desktop.server.state", side_effect=fail_terminal):
            with self.assertRaises(OSError):
                manager.cancel(job)
        self.assertEqual(observed, [(True, True)])
        self.assertIsNotNone(manager.children[job].poll())
        self.assertFalse(claim.active)
        self.assertFalse(manager.terminal_writers)
        self.assertTrue((manager.path(job) / "job.json").is_file())
        self.assertLessEqual(census(manager.workspace).bytes, manager.disk_budget)

    def test_stale_status_cannot_replace_concurrent_terminal_state(self):
        manager = self.manager()
        job = self.job(manager)
        target = manager.path(job) / "state.json"
        target.write_text(json.dumps({"id": job, "state": "queued"}))

        class Child:
            returncode = -15

            def poll(self):
                return -15

        manager.children[job] = Child()
        ready = threading.Event()
        finish = threading.Event()
        errors = []
        results = []
        real = __import__(
            "tools.desktop.server", fromlist=["read_workspace_state"]
        ).read_workspace_state

        def stale_read(path, **kwargs):
            value = real(path, **kwargs)
            if not ready.is_set() and threading.current_thread().name == "stale-status":
                ready.set()
                self.assertTrue(finish.wait(5))
            return value

        def observe():
            try:
                results.append(manager.status(job))
            except BaseException as error:
                errors.append(error)

        with patch("tools.desktop.server.read_workspace_state", side_effect=stale_read):
            thread = threading.Thread(target=observe, name="stale-status")
            thread.start()
            try:
                self.assertTrue(ready.wait(5))
                # A producer's newer terminal commits while the older observer
                # is paused after its initial state sample.
                with manager.lock:
                    claim = manager.budget.reserve(manager.path(job), 65536)
                    try:
                        real_state = __import__("tools.desktop.server", fromlist=["state"]).state
                        real_state(target, {"id": job, "state": "cancelled"})
                    finally:
                        claim.release()
                finish.set()
                thread.join(5)
            finally:
                finish.set()
                thread.join(5)
        self.assertFalse(errors)
        self.assertEqual(results[0]["state"], "cancelled")
        self.assertEqual(json.loads(target.read_text())["state"], "cancelled")

    def test_research_run_denies_before_adapter_and_releases_on_base_exception(self):
        manager = self.manager()
        job = self.job(manager)
        with patch("tools.desktop.server.adapters.run_adapter") as adapter:
            with self.assertRaises(StorageDenied):
                manager.run_research(job, "container")
        adapter.assert_not_called()
        manager.disk_budget = 64 * 1024 * 1024
        manager.budget.limit = manager.disk_budget
        with patch("tools.desktop.server.adapters.run_adapter", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                manager.run_research(job, "container")
        self.assertFalse(manager.budget.reservations)
        self.assertFalse(manager.research_lock.locked())

    def test_import_export_envelopes_and_failed_zip_cleanup_retained(self):
        manager = self.manager(1024 * 1024)
        job = self.job(manager)
        value = container_normalize(self.source)
        a = manager.import_research(job, value)
        b = manager.import_research(job, value)
        with patch("tools.desktop.server.bundle.create") as create:
            with self.assertRaises(StorageDenied):
                manager.export_bundle(job, a["id"], b["id"], True)
        create.assert_not_called()
        manager.disk_budget = 256 * 1024 * 1024
        manager.budget.limit = manager.disk_budget

        def failed_zip(path, *args, **kwargs):
            (Path(path).parent / ".research-owned-partial").write_bytes(b"x" * 40000)
            raise OSError("cleanup failed")

        with patch("tools.desktop.server.bundle.create", side_effect=failed_zip):
            with self.assertRaises(OSError):
                manager.export_bundle(job, a["id"], b["id"], True)
        self.assertFalse(manager.budget.reservations)
        self.assertGreaterEqual(int(manager.budget.status()["retained_bytes"]), 40000)


if __name__ == "__main__":
    unittest.main()
