"""Tiny local replay cache tests. The worker produces deterministic fixture bytes."""

import errno
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from tools.desktop import investigation
from tools.desktop.investigation import job_key, job_store, jobs, retention
from tools.desktop.investigation.common import Problem, canonical, digest
from tools.schemas import Validator

ROOT = Path(__file__).resolve().parents[2]
SAMPLES = ROOT / "tools/tests/fixtures/schema_samples"


def request(index=0):
    job = json.loads((SAMPLES / "replay-job.v1.json").read_bytes())
    if index:
        job["inputs"]["session"] = digest(index)
        job["key"] = job_key.key(job["inputs"])
    return job


def output(job, stage, checkpoint, content=b"fixture replay"):
    # Member-local frame zero means before the first packet in that member.
    rows = [
        dict(
            member=n,
            frame=frame,
            session=job["inputs"]["session"],
            scope_sha256=digest("scope"),
            reason=reason,
            kind=kind,
            missing_bytes=missing,
        )
        for n, frame, reason, kind, missing in (
            (1, "3", "midstream_start", "pairing-limiting", None),
            (2, "0", "chain_gap", "reconstruction-limiting", "unknown"),
            (3, "0", "member_boundary", "informational", None),
        )
    ]
    export = stage / "export"
    export.mkdir()
    (export / "session.pcapng").write_bytes(content)
    raw = canonical(dict(boundaries=rows)) + b"\n"
    (export / "manifest.json").write_bytes(raw)
    checkpoint("export")
    sha = hashlib.sha256(raw).hexdigest()
    replay = dict(manifest_sha256=sha, applied_boundaries=rows, connection_ends=[])
    (stage / "replay.json").write_bytes(canonical(replay))
    (stage / "bundles.json").write_bytes(canonical(dict(bundles=[])))
    (stage / "map.json").write_bytes(b"{}")
    checkpoint("output")
    return dict(boundaries=rows, export_manifest_sha256=sha)


def crash(root, stage):
    def exit_at(event):
        if stage == event:
            os._exit(52)

    jobs.Jobs(Path(root), output, event=exit_at).run(request())


class ReplayJobs(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.job = request()
        self.key = self.job["key"]

    def test_schema_golden_and_stable_envelopes(self):
        service = jobs.Jobs(self.root, output)
        result = service.run(self.job)
        self.assertFalse(result["cache_hit"])
        manifest = result["manifest"]
        self.assertEqual(manifest["key"], self.key)
        self.assertEqual(
            canonical(manifest) + b"\n", (SAMPLES / "analysis-manifest.v1.json").read_bytes()
        )
        schema = json.loads((ROOT / "docs/schemas/analysis-manifest.v1.schema.json").read_bytes())
        validator = Validator(schema)
        self.assertEqual(validator.errors(manifest), [])
        self.assertTrue(validator.errors(dict(manifest, files=manifest["files"][1:])))
        bad = [dict(manifest["boundaries"][1], kind="informational")]
        self.assertTrue(validator.errors(dict(manifest, boundaries=bad)))
        self.assertEqual([r["frame"] for r in manifest["boundaries"]], ["3", "0", "0"])
        self.assertEqual(result["manifest_sha256"], digest(manifest))
        other = dict(self.job, snapshot=digest("other snapshot"))
        self.assertTrue(service.run(other)["cache_hit"])
        self.assertEqual(service.load(other), manifest)
        for job in (self.job, other):
            self.assertEqual(service.envelope(self.key, job["snapshot"]), job)
        changed = request(1)
        self.assertNotEqual(service.run(changed)["key"], self.key)
        self.assertEqual(service.load(self.job), manifest)
        self.assertEqual(len(list(service.results.iterdir())), 2)

    def test_identical_requests_join_one_worker(self):
        entered, release, attached = threading.Event(), threading.Event(), threading.Event()
        launches = []

        def worker(*args):
            launches.append(1)
            entered.set()
            self.assertTrue(release.wait(3))
            return output(*args)

        def event(point):
            if point == "envelope" and entered.is_set():
                attached.set()

        service = jobs.Jobs(self.root, worker, concurrency=2, event=event)
        with ThreadPoolExecutor(2) as pool:
            first = pool.submit(service.run, self.job)
            self.assertTrue(entered.wait(3))
            second = pool.submit(service.run, self.job)
            self.assertTrue(attached.wait(3))
            release.set()
            one, two = first.result(3), second.result(3)
        self.assertEqual(launches, [1])
        self.assertFalse(one["cache_hit"])
        self.assertTrue(two["cache_hit"])
        self.assertEqual(one["manifest"], two["manifest"])

    def test_attached_caller_checks_its_own_budget(self):
        entered, release, attached = threading.Event(), threading.Event(), threading.Event()

        def worker(*args):
            entered.set()
            self.assertTrue(release.wait(3))
            return output(*args)

        def event(point):
            if point == "envelope" and entered.is_set():
                attached.set()

        service = jobs.Jobs(self.root, worker, event=event)
        small = dict(self.job, limits=dict(self.job["limits"], max_bytes=1))
        with ThreadPoolExecutor(2) as pool:
            owner = pool.submit(service.run, self.job)
            self.assertTrue(entered.wait(3))
            waiting = pool.submit(service.run, small)
            self.assertTrue(attached.wait(3))
            release.set()
            self.assertEqual(owner.result(3)["state"], "complete")
            denied = waiting.result(3)
        self.assertEqual(denied["error"], "job_byte_budget")
        self.assertEqual(denied["envelope_sha256"], digest(small))
        self.assertNotIn("manifest", denied)
        self.assertTrue(service.run(self.job)["cache_hit"])

    def test_cached_owner_refusal_does_not_reject_an_attached_reader(self):
        submitted = threading.Event()

        def event(point):
            if point == "envelope":
                submitted.set()

        service = jobs.Jobs(self.root, output, concurrency=1, event=event)
        service.run(self.job)
        submitted.clear()
        small = dict(self.job, limits=dict(self.job["limits"], max_bytes=1))
        with ThreadPoolExecutor(2) as pool:
            with service.slots:
                owner = pool.submit(service.run, small)
                self.assertTrue(submitted.wait(3))
                submitted.clear()
                waiting = pool.submit(service.run, self.job)
                self.assertTrue(submitted.wait(3))
            self.assertEqual(owner.result(3)["error"], "job_byte_budget")
            accepted = waiting.result(3)
        self.assertTrue(accepted["cache_hit"])
        self.assertEqual(accepted["manifest"], service.load(self.job))

    def test_reopening_an_older_snapshot_ignores_smaller_denied_recipes(self):
        service = jobs.Jobs(self.root, output)
        service.run(self.job)
        other = dict(self.job, snapshot=digest("new snapshot"))
        service.run(other)
        for n in range(1, 9):
            smaller = dict(self.job, limits=dict(self.job["limits"], max_bytes=n))
            self.assertEqual(service.run(smaller)["error"], "job_byte_budget")
        restored = service.envelope(self.job["key"], self.job["snapshot"])
        self.assertEqual(restored, self.job)
        self.assertTrue(service.run(restored)["cache_hit"])

    def test_two_private_workers_publish_once_and_loser_checks_winner(self):
        # Bypass the service's ordinary attachment path to force the rename race.
        race = threading.Barrier(2, timeout=4)
        services = [jobs.Jobs(self.root, output) for _ in range(2)]
        services[0].submit(self.job)
        renamed = []
        rename = os.rename

        def simultaneous(source, destination):
            race.wait()
            rename(source, destination)
            renamed.append(destination)

        with patch("os.rename", simultaneous), ThreadPoolExecutor(2) as pool:
            futures = [pool.submit(service.run, self.job) for service in services]
            results = [future.result(6) for future in futures]
        self.assertEqual(renamed, [services[0].results / self.key])
        self.assertEqual(sorted(r["cache_hit"] for r in results), [False, True])
        self.assertEqual(results[0]["manifest"], results[1]["manifest"])
        service = services[0]
        self.assertEqual(service.load(self.job), results[0]["manifest"])
        self.assertEqual(list(service.store.work.iterdir()), [])
        self.assertEqual(list(service.results.iterdir()), [service.results / self.key])

    def test_cancel_between_output_and_commit_and_queued_cancel(self):
        entered, release = threading.Event(), threading.Event()

        def pause(point):
            if point == "output":
                entered.set()
                self.assertTrue(release.wait(3))

        service = jobs.Jobs(self.root, output, event=pause)
        self.assertEqual(service.submit(self.job)["state"], "queued")
        queued = request(1)
        service.submit(queued)
        self.assertEqual(service.cancel(queued["key"])["state"], "cancelled")
        with ThreadPoolExecutor(1) as pool:
            future = pool.submit(service.run, self.job)
            self.assertTrue(entered.wait(3))
            self.assertEqual(service.state(self.key)["state"], "running")
            with self.assertRaisesRegex(Problem, "job_busy"):
                service.evict(self.key)
            self.assertEqual(service.cancel(self.key)["state"], "cancelling")
            release.set()
            self.assertEqual(future.result(3)["state"], "cancelled")
        self.assertFalse((service.results / self.key).exists())
        self.assertEqual(list(service.store.work.iterdir()), [])

    def test_four_slots_fifth_waits_and_invalid_configuration_is_rejected(self):
        with self.assertRaisesRegex(Problem, "job_concurrency"):
            jobs.Jobs(self.root, output, concurrency=5)
        entered, release, lock = threading.Event(), threading.Event(), threading.Lock()
        starts = []

        def worker(*args):
            with lock:
                starts.append(1)
                if len(starts) == 4:
                    entered.set()
            self.assertTrue(release.wait(3))
            return output(*args)

        service = jobs.Jobs(self.root, worker, concurrency=4)
        with ThreadPoolExecutor(5) as pool:
            futures = [pool.submit(service.run, request(n)) for n in range(4)]
            self.assertTrue(entered.wait(3))
            fifth = request(5)
            service.submit(fifth)
            futures.append(pool.submit(service.run, fifth))
            self.assertEqual(service.state(fifth["key"])["state"], "queued")
            self.assertEqual(len(starts), 4)
            release.set()
            for future in futures:
                self.assertEqual(future.result(3)["state"], "complete")

    def test_exact_output_budget_and_one_byte_over(self):
        service = jobs.Jobs(self.root, output)
        result = service.run(self.job)
        path = service.results / self.key
        size = sum(p.stat().st_size for p in path.rglob("*") if p.is_file())
        self.job["limits"]["max_bytes"] = size - 1
        self.assertEqual(service.run(self.job)["error"], "job_byte_budget")
        self.assertTrue(path.exists())
        service.evict(self.key)
        denied = service.run(self.job)
        self.assertEqual((denied["error"], denied["attempts"]), ("job_byte_budget", 1))
        self.assertFalse(path.exists())
        self.job["limits"]["max_bytes"] = size
        self.assertEqual(service.run(self.job)["manifest"], result["manifest"])

    def test_deadline_inclusive_then_one_millisecond_over(self):
        for index, elapsed in enumerate((10, 11)):
            job = request(index)
            job["limits"]["timeout_ms"] = 10
            ticks = [0]

            def worker(*args, ms=elapsed, clock=ticks):
                clock[0] += ms * 1_000_000
                return output(*args)

            service = jobs.Jobs(self.root, worker, clock=lambda clock=ticks: clock[0])
            state = service.run(job)
            self.assertEqual(state["state"], "complete" if elapsed == 10 else "failed")
            if elapsed > 10:
                self.assertEqual((state["error"], state["attempts"]), ("job_time_budget", 1))

    def test_real_worker_exit_transient_io_and_permanent_failures(self):
        launches = []

        def exit_worker(*_):
            launches.append(1)
            subprocess.run(
                [sys.executable, "-B", "-c", "raise SystemExit(19)"], timeout=3, check=True
            )

        state = jobs.Jobs(self.root, exit_worker).run(self.job)
        self.assertEqual((state["error"], state["attempts"], len(launches)), ("worker_exit", 3, 3))
        attempts = []

        def transient(*args):
            attempts.append(args[1])
            if len(attempts) < 3:
                raise OSError(errno.EIO, "temporary")
            return output(*args)

        self.assertEqual(jobs.Jobs(self.root, transient).run(self.job)["state"], "complete")
        self.assertEqual(len(set(attempts)), 3)
        for n, code in enumerate(
            (
                "source_quarantined",
                "record_verification_failed",
                "malformed_input",
                "workspace_disk_budget",
            ),
            1,
        ):

            def permanent(*_, reason=code):
                raise Problem(reason, "source", "restore_dependency")

            result = jobs.Jobs(self.root, permanent).run(request(n))
            self.assertEqual((result["attempts"], result["error"]), (1, code))

    def test_crash_after_each_publication_step_in_child_process(self):
        script = """
import sys, tools.tests, tools.desktop.investigation
tools.tests.__path__.insert(0,sys.argv[1])
tools.desktop.investigation.__path__[:] = sys.argv[4:]
from tools.tests.test_replay_jobs import crash
crash(sys.argv[2],sys.argv[3])
"""
        for point in ("envelope", "export", "output", "rename", "complete"):
            with self.subTest(point=point):
                root = self.root / point
                root.mkdir()
                command = [
                    sys.executable,
                    "-B",
                    "-c",
                    script,
                    Path(__file__).parent,
                    root,
                    point,
                    *investigation.__path__,
                ]
                self.assertEqual(subprocess.run(command, timeout=8).returncode, 52)
                service = jobs.Jobs(root, output)
                recovered = service.recover(retry=service.run)
                if point == "complete":
                    self.assertEqual(recovered, [])
                else:
                    expected = {"rename": "complete", "envelope": "queued"}.get(
                        point, "interrupted"
                    )
                    self.assertEqual(recovered[0]["state"], expected)
                self.assertEqual(service.state(self.key)["state"], "complete")
                self.assertEqual(
                    service.state(self.key)["attempts"], 2 if point in ("export", "output") else 1
                )
                self.assertEqual(service.load(self.job)["key"], self.key)
                self.assertFalse(list(service.store.work.iterdir()))

    def test_corrupt_bytes_quarantined_and_corrupt_manifest_rejected(self):
        service = jobs.Jobs(self.root, output)
        manifest = service.run(self.job)["manifest"]
        path = service.results / self.key
        for name in ("replay.json", "export/session.pcapng", job_store.MANIFEST):
            before = (path / name).read_bytes()
            damaged = before[:-1] + b"!"
            (path / name).write_bytes(damaged)
            result = service.run(self.job)
            self.assertEqual(result["issues"], ["cache_entry_corrupt"])
            self.assertEqual(result["manifest"], manifest)
            self.assertEqual((path / name).read_bytes(), before)
            self.assertTrue(
                any((p / name).read_bytes() == damaged for p in service.store.quarantine.iterdir())
            )
        (path / "foreign").write_bytes(b"unexpected")
        with self.assertRaisesRegex(Problem, "cache_entry_corrupt"):
            service.load(self.job)
        self.assertFalse(path.exists())

    def test_manifest_reseal_does_not_replace_the_outside_digest(self):
        service = jobs.Jobs(self.root, output)
        first = service.run(self.job)
        directory = service.results / self.key
        path = directory / "replay.json"
        value = json.loads(path.read_bytes())
        path.write_bytes(canonical(dict(value, altered=True)))
        manifest_path = directory / job_store.MANIFEST
        changed = json.loads(manifest_path.read_bytes())
        row = next(f for f in changed["files"] if f["path"] == path.name)
        row.update(bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        manifest_path.write_bytes(canonical(changed))
        result = service.verify(self.job)
        self.assertEqual(result["issues"], ["cache_entry_corrupt"])
        self.assertEqual(result["manifest_sha256"], first["manifest_sha256"])
        self.assertEqual(result["reproduction"], "reproduced")
        self.assertEqual(json.loads(path.read_bytes()), value)

    def test_misreported_boundaries_or_stray_files_are_never_published(self):
        for n, fault in enumerate(("kind", "frame", "unexpected")):

            def worker(job, stage, checkpoint, corruption=fault):
                result = output(job, stage, checkpoint)
                if corruption == "unexpected":
                    (stage / "extra").write_bytes(b"x")
                else:
                    result["boundaries"][1][corruption] = (
                        "informational" if corruption == "kind" else "1"
                    )
                return result

            service = jobs.Jobs(self.root, worker)
            state = service.run(request(n))
            self.assertEqual(state["state"], "failed")
            self.assertEqual(state["attempts"], 1)
            self.assertEqual(state["error"], "malformed_output")
            self.assertFalse(list(service.results.iterdir()))

    def test_job_key_mismatch_and_unowned_paths_are_refused(self):
        service = jobs.Jobs(self.root, output)
        altered = request()
        altered["inputs"]["payload_bytes_omitted"] = True
        with self.assertRaisesRegex(Problem, "invalid_replay_job"):
            service.run(altered)
        with self.assertRaisesRegex(Problem, "invalid_identifier"):
            service.evict("../outside")
        self.assertFalse(list(service.store.jobs.iterdir()))
        self.assertFalse(list(service.results.iterdir()))

    def test_intact_and_corrupt_pinned_entries_without_executable(self):
        for index, reason in enumerate(("pinned_executable_missing", "pinned_executable_mismatch")):
            job = request(index)
            service = jobs.Jobs(self.root, output)
            first = service.run(job)
            self.assertEqual(service.verify(job)["reproduction"], "reproduced")
            retention.pin(
                self.root,
                job["snapshot"],
                [dict(kind="replay_result", key=job["key"], sha256=first["manifest_sha256"])],
                case_revision=digest(index),
            )

            def unavailable(*args, code=reason):
                raise Problem(code, "pcap-session", "register_pinned_executable")

            service.worker = unavailable
            with patch("subprocess.Popen", side_effect=AssertionError):
                good = service.verify(job)
                self.assertEqual(good["reproduction"], "reproduction_unavailable")
                self.assertEqual(good["reason"], reason)
                self.assertEqual(good["manifest"], first["manifest"])
                (service.results / job["key"] / "bundles.json").write_bytes(b"broken")
                bad = service.verify(job)
            self.assertEqual(bad["state"], "failed")
            self.assertEqual(
                bad["issues"], ["cache_entry_corrupt", "reproduction_unavailable", reason]
            )
            self.assertNotIn("manifest", bad)
            self.assertFalse((service.results / job["key"]).exists())

    def test_reproduction_mismatch_never_overwrites_result(self):
        service = jobs.Jobs(self.root, output)
        original = service.run(self.job)
        service.worker = lambda *args: output(*args, content=b"different")
        verification = service.verify(self.job)
        self.assertEqual(verification["reproduction"], "reproduction_mismatch")
        self.assertEqual(service.load(self.job), original["manifest"])

    def test_pin_aware_eviction_removes_results_only(self):
        service = jobs.Jobs(self.root, output)
        result = service.run(self.job)
        evidence = [self.root / name for name in ("receipt", "range_index", "object_version")]
        for path in evidence:
            path.write_bytes(path.name.encode())
        token = retention.pin(
            self.root,
            self.job["snapshot"],
            [dict(kind="replay_result", key=self.key, sha256=result["manifest_sha256"])],
        )
        self.assertEqual(service.evict(self.key)["outcome"], "retained_pinned_by_case")
        self.assertEqual(service.load(self.job), result["manifest"])
        self.assertEqual(retention.release(self.root, token)["outcome"], "released_by_policy")
        self.assertEqual(service.evict(self.key)["outcome"], "evicted")
        self.assertEqual(service.evict(self.key)["outcome"], "absent")
        self.assertEqual(service.envelope(self.key, self.job["snapshot"]), self.job)
        for path in evidence:
            self.assertEqual(path.read_bytes(), path.name.encode())
