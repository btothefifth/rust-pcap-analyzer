"""Local replay queue. One Jobs instance per exclusively owned workspace."""

import errno
import re
import shutil
import subprocess
import threading
import time
from concurrent.futures import Future

from ..resources import publish_state
from ..storage import StorageDenied, census
from . import job_key, job_store
from .common import HEX, Problem, checked, digest, read, seal, sync

_STATES = {"queued", "running", "cancelling", "complete", "failed", "cancelled", "interrupted"}
_RETRY = {"worker_exit", "native_failure", "transient_io"}
_PINNED = {"pinned_executable_missing", "pinned_executable_mismatch"}
_ATTEMPTS = 3


def _failure(exc):
    if isinstance(exc, Problem):
        return exc.code
    if isinstance(exc, subprocess.CalledProcessError):
        return "worker_exit"
    if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)):
        return "job_time_budget"
    if isinstance(exc, StorageDenied):
        return "workspace_disk_budget"
    if isinstance(exc, OSError):
        if exc.errno in (errno.ENOSPC, errno.EDQUOT):
            return "workspace_disk_budget"
        if exc.errno in (errno.EAGAIN, errno.EINTR, errno.EIO, errno.EBUSY, errno.ETIMEDOUT):
            return "transient_io"
        return "workspace_io"
    return "malformed_output"


class Jobs:
    """The caller provides a trusted worker and holds workspace ownership.

    run() is synchronous. Concurrent callers attach to the same pending key.
    The worker polls checkpoint() at native process and file boundaries.
    """

    def __init__(
        self,
        root,
        worker,
        *,
        validate=job_key.validate,
        concurrency=1,
        clock=time.monotonic_ns,
        event=lambda stage: None,
        read_only=False,
    ):
        if type(concurrency) is not int or not 1 <= concurrency <= 4:
            raise Problem("job_concurrency", "workers", "check_request")
        self.store = job_store.Store(root, read_only=read_only)
        self.results = self.store.results
        self.worker = worker
        self.validate = validate
        self.clock = clock
        self.event = event
        self.slots = threading.BoundedSemaphore(concurrency)
        self.lock = threading.RLock()
        self.pending = {}

    def _save(self, state, status, **extra):
        state.update(state=status, **extra)
        publish_state(self.store.directory(state["key"]) / "state.json", state)
        return state.copy()

    def state(self, key):
        with self.lock:
            path = self.store.directory(key) / "state.json"
            if not path.exists():
                raise Problem("job_missing", key, "submit_job")
            state = read(path, 65536)
            if (
                not isinstance(state, dict)
                or state.get("key") != key
                or not isinstance(state.get("state"), str)
                or state["state"] not in _STATES
                or type(state.get("attempts")) is not int
                or not 0 <= state["attempts"] <= _ATTEMPTS
                or not isinstance(state.get("issues"), list)
            ):
                raise Problem("job_state_invalid", key, "inspect_workspace")
            return state

    def _read(self, key, sha):
        job = read(self.store.directory(key) / (checked(sha) + ".json"))
        self.validate(job)
        if job["key"] != key or digest(job) != sha:
            raise Problem("job_envelope_invalid", key, "inspect_workspace")
        return job

    def recipe(self, key):
        """Return the envelope of the last run, whatever snapshot it came from."""
        with self.lock:
            return self._read(key, self.state(key)["envelope_sha256"])

    def envelope(self, key, snapshot):
        """Return a submitted envelope for this key and originating snapshot."""
        checked(snapshot)
        with self.lock:
            state = self.state(key)
            preferred = state["envelope_sha256"]
            job = self._read(key, preferred)
            if job["snapshot"] == snapshot:
                return job
            best = None
            for path in sorted(self.store.directory(key).glob("*.json")):
                if path.stem != preferred and HEX.fullmatch(path.stem):
                    job = self._read(key, path.stem)
                    if job["snapshot"] == snapshot and (
                        best is None or job["limits"]["max_bytes"] > best["limits"]["max_bytes"]
                    ):
                        best = job
            if best is not None:
                return best
        raise Problem("snapshot_mismatch", key, "reopen_under_snapshot")

    def _require_writer(self):
        if self.store.read_only:
            raise Problem("read_only", "replay", "use_workspace_owner")

    def remember(self, job):
        """Bind the request to its snapshot, so that its result can be reopened later."""
        self._require_writer()
        self.validate(job)
        key = checked(job["key"])
        with self.lock:
            directory = self.store.directory(key)
            if not directory.exists():
                directory.mkdir()
                sync(directory.parent)
            seal(directory / (digest(job) + ".json"), job)
            self.event("envelope")
        return directory

    def expected(self, key):
        """The digest a result had when it was made. It outlives the result."""
        path = self.store.directory(key) / "analysis-sha256"
        return read(path, 1024)["sha256"] if path.is_file() else None

    def agrees(self, key, sha256):
        """Whether what was made from an earlier result still holds. It does if nothing is known
        of that result any more, also while somebody makes it again."""
        expected = self.expected(key)
        if expected is None and (self.store.directory(key) / "state.json").exists():
            # A finished job without its digest is damaged.
            return self.state(key)["state"] != "complete"
        return expected in (None, sha256)

    def submit(self, job):
        key, sha = checked(job["key"]), digest(job)
        with self.lock:
            directory = self.remember(job)
            if (directory / "state.json").exists():
                current = self.state(key)
                if key in self.pending or current["state"] in (
                    "queued",
                    "running",
                    "cancelling",
                    "interrupted",
                ):
                    return current
                if current["state"] == "complete" and (self.results / key).exists():
                    return current
            return self._save(dict(key=key, attempts=0, envelope_sha256=sha, issues=[]), "queued")

    def cancel(self, key):
        self._require_writer()
        with self.lock:
            state = self.state(key)
            if state["state"] in ("queued", "interrupted", "running", "cancelling"):
                if key in self.pending:
                    self.pending[key][1].set()
                if state["state"] in ("running", "cancelling"):
                    return self._save(state, "cancelling")
                return self._save(state, "cancelled", error="cancelled")
            return state

    def evict(self, key):
        self._require_writer()
        with self.lock:
            if checked(key) in self.pending:
                raise Problem("job_busy", key, "retry")
            return self.store.evict(key)

    def forget(self, key):
        self._require_writer()
        with self.lock:
            if checked(key) not in self.pending:
                self.store.forget(key)

    def load(self, job):
        self.validate(job)
        with self.lock:
            return self.store.load(job)

    def run(self, job, *, limits=None, expected=None):
        """Query budgets constrain this attempt, never the saved replay recipe. A new result with
        another digest than the `expected` one is not kept."""
        return self._join(job, False, limits, expected)

    def verify(self, job):
        """Require a fresh byte-for-byte reproduction against the pinned result."""
        result = self._join(job, True)
        if result["state"] == "complete" and "reproduction" not in result:
            # An uncached first build has no previous result to compare.
            check = self._join(job, True)
            check["issues"] = result["issues"] + check["issues"]
            check["cache_hit"] = result["cache_hit"]
            return check
        return result

    def _join(self, job, verify, limits=None, expected=None):
        attempt = job
        if limits is not None:
            attempt = dict(job, limits=dict(limits))
            self.validate(attempt)
            if any(n > job["limits"][k] for k, n in limits.items()):
                raise Problem("invalid_request", "limits", "reduce_input")
        with self.lock:
            state = self.submit(job)
            key = state["key"]
            owner = key not in self.pending
            if owner:
                self.pending[key] = Future(), threading.Event()
            done, stop = self.pending[key]
        if not owner:
            return self._attached(done.result(), job, attempt)
        try:
            with self.slots:
                state["envelope_sha256"] = digest(job)
                result = self._execute(attempt, state, stop, verify, expected)
        except BaseException as exc:
            with self.lock:
                del self.pending[key]
                done.set_exception(exc)
            raise
        with self.lock:
            del self.pending[key]
            done.set_result(result)
        return result

    def _attached(self, result, job, attempt):
        if result["state"] != "complete":
            if result.get("error") != "job_byte_budget":
                return result.copy()
            retained = self.state(job["key"])
            if retained["state"] != "complete":
                return result.copy()
            result = retained
        try:
            manifest = self.load(attempt)
        except Problem as exc:
            if exc.code != "job_byte_budget":
                raise
            return dict(
                key=job["key"],
                envelope_sha256=digest(job),
                state="failed",
                attempts=result["attempts"],
                issues=result["issues"],
                error=exc.code,
                cache_hit=False,
            )
        return dict(result, cache_hit=True, envelope_sha256=digest(job), manifest=manifest)

    def _complete(self, state, manifest, hit, **extra):
        saved = self._save(state, "complete", manifest_sha256=digest(manifest))
        self.event("complete")
        return dict(saved, manifest=manifest, cache_hit=hit, **extra)

    def _failed(self, state, code, original=None):
        unavailable = code in _PINNED
        if unavailable:
            state["issues"].append("reproduction_unavailable")
        state["issues"].append(code)
        if original is not None:
            reproduction = (
                "reproduction_mismatch"
                if code == "reproduction_mismatch"
                else "reproduction_unavailable"
            )
            return self._complete(state, original, True, reproduction=reproduction, reason=code)
        status = "cancelled" if code in ("cancelled", "import_cancelled") else "failed"
        result = self._save(state, status, error=code)
        if unavailable:
            result.update(reproduction="reproduction_unavailable", reason=code)
        return dict(result, cache_hit=False)

    def _execute(self, job, state, stop, verify, expected=None):
        key = job["key"]
        original = None
        with self.lock:
            if stop.is_set():
                return self._failed(state, "cancelled")
            try:
                original = self.load(job)
            except Problem as exc:
                if exc.code == "cache_entry_corrupt":
                    state["issues"] = [exc.code]
                elif exc.code == "job_byte_budget":
                    return dict(state, state="failed", error=exc.code, cache_hit=False)
                elif exc.code != "cache_entry_missing":
                    return self._failed(state, exc.code)
            if original is not None:
                state["issues"] = []
                if not verify:
                    return self._complete(state, original, True)
            if state["state"] == "complete":
                state["attempts"] = 0
                state.pop("manifest_sha256", None)
            pinned = (self.store.directory(key) / "analysis-sha256").is_file()
        deadline = self.clock() + job["limits"]["timeout_ms"] * 1_000_000
        while True:
            with self.lock:
                if stop.is_set():
                    return self._failed(state, "cancelled")
                if state["attempts"] >= _ATTEMPTS:
                    return self._failed(state, "retry_exhausted", original)
                self._save(state, "running", attempts=state["attempts"] + 1)
            stage = self.store.stage(key)

            def checkpoint(point=None, *, directory=stage):
                if point is not None:
                    self.event(point)
                if stop.is_set():
                    raise Problem("cancelled", key, "submit_job")
                if self.clock() > deadline:
                    raise Problem("job_time_budget", key, "raise_budget")
                job_store.budget(census(directory, max_entries=64).bytes, job)

            try:
                stage.mkdir()
                checkpoint()
                details = self.worker(job, stage, checkpoint)
                checkpoint()
                manifest = job_store.finish(stage, job, details)
                with self.lock:
                    if original is None and expected not in (None, digest(manifest)):
                        return self._failed(state, "reproduction_mismatch")
                    checkpoint()
                    if original is not None:
                        if manifest != original:
                            return self._failed(state, "reproduction_mismatch", original)
                        return self._complete(
                            state, original, True, reproduction="reproduced", reason=None
                        )
                    winner, published = self.store.publish(stage, job, manifest)
                    if published:
                        self.event("rename")
                    if verify and pinned and published:
                        # Store.publish also checked the digest retained outside the cache.
                        return self._complete(
                            state, winner, False, reproduction="reproduced", reason=None
                        )
                    return self._complete(state, winner, not published)
            except (
                OSError,
                subprocess.SubprocessError,
                ValueError,
                TypeError,
                KeyError,
                AttributeError,
            ) as exc:
                # A rename is irreversible here. Leave running state for startup
                # reconciliation if the later durability or state write fails.
                if not stage.exists() and (self.results / key).is_dir():
                    raise Problem("job_commit_interrupted", key, "recover_jobs") from exc
                code = _failure(exc)
                with self.lock:
                    if stop.is_set():
                        return self._failed(state, "cancelled")
                    if code not in _RETRY or state["attempts"] >= _ATTEMPTS:
                        return self._failed(state, code, original)
            finally:
                if stage.exists():
                    shutil.rmtree(stage)

    def recover(self, retry=None):
        """At startup reconcile committed results and retry only unfinished work."""
        self._require_writer()
        waiting = []
        recovered = []
        with self.lock:
            if self.pending:
                raise Problem("job_busy", "replay", "retry")
            for path in self.store.work.iterdir():
                if re.fullmatch("[a-f0-9]{64}-[a-f0-9]{32}", path.name):
                    shutil.rmtree(path)
            for directory in sorted(self.store.jobs.iterdir()):
                key = checked(directory.name)
                if not (directory / "state.json").exists():
                    candidates = sorted(
                        p.stem for p in directory.glob("*.json") if HEX.fullmatch(p.stem)
                    )
                    if not candidates:
                        continue
                    job = self._read(key, candidates[0])
                    state = self.submit(job)
                else:
                    state = self.state(key)
                    if state["state"] in ("complete", "failed", "cancelled"):
                        continue
                    job = self._read(key, state["envelope_sha256"])
                if state["state"] == "cancelling":
                    recovered.append(self._failed(state, "cancelled"))
                    continue
                try:
                    manifest = self.load(job)
                except Problem as exc:
                    if exc.code == "cache_entry_corrupt":
                        state["issues"] = [exc.code]
                    elif exc.code != "cache_entry_missing":
                        raise
                    if state["state"] == "running":
                        self._save(state, "interrupted")
                    recovered.append(state)
                    waiting.append(job)
                else:
                    recovered.append(self._complete(state, manifest, True))
        if retry is not None:
            for job in waiting:
                retry(job)
        return recovered
