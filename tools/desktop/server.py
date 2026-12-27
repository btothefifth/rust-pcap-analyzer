"""Local-only evidence explorer with isolated workers and bounded query endpoints.

Security boundary: trusted local account and stable capture/workspace parents.
No generic shell or arbitrary filesystem access is exposed to the browser.
"""

from __future__ import annotations

import argparse
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from tools.evidence.incoming import Incoming
from tools.product.comparison import validate as validate_interpretation
from tools.research import adapters, bundle, cases
from tools.research.contract import (
    canonical,
    compare_fields,
    decode_json,
    file_identity,
    read_json,
)

from . import event_archive, frames, providers, quick, store, transactions
from .investigation import helpers
from .investigation.common import Problem
from .investigation.common import canonical as workspace_json
from .investigation.http import HTTP_BYTES, Endpoint
from .investigation.http import PREFIX as WORKSPACE_PREFIX
from .run_process import RunProcess
from .storage import (
    DISK_BUDGET,
    MAX_EXPORTS,
    MAX_JOBS,
    MAX_RESEARCH,
    MIN_JOB_BUDGET,
    OWNER,
    StorageDenied,
    WorkspaceBudget,
    inherited,
    interruptible,
    private,
    private_files,
    take,
)
from .worker import state

ROOT = Path(__file__).resolve().parents[2]
WEB = ROOT / "desktop/web"
# The page is served as it is checked in: one document, stylesheets and ES modules, with
# no build step. Every file a browser may fetch is named here; nothing else is served.
PAGE_FILES = (
    "style.css",
    "workbench.css",
    "packets.mjs",
    "quick.mjs",
    "bytes.mjs",
    "library.mjs",
    "icons.mjs",
    "transactions.css",
    "investigator.css",
    "investigator.mjs",
    "session-explorer.mjs",
    "session-packets.mjs",
    "quality.mjs",
    "questions.mjs",
    "cases.mjs",
    "case-form.mjs",
    "search-panel.mjs",
    "register-search.mjs",
    "pairs.mjs",
    "point-search.mjs",
    "investigation-tools.mjs",
    "topology.mjs",
    "transactions.mjs",
    "witnesses.mjs",
    "damage.mjs",
    "app.js",
    "model.mjs",
    "state.mjs",
    "ui.mjs",
    "api.mjs",
    "jobs.mjs",
    "views.mjs",
    "overview.mjs",
    "events.mjs",
    "display.mjs",
    "display.css",
    "decoded-fields.mjs",
    "decoded-fields.css",
    "inspector.mjs",
    "timeline.mjs",
    "recorders.mjs",
    "research.mjs",
    "catalog.mjs",
)
STATIC = {"/": "index.html"} | {"/" + name: name for name in PAGE_FILES}
CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
}


class RequestDenied(Exception):
    """An explicit host, origin, or bearer-token rejection."""


class WorkspaceStateUnavailable(Exception):
    """A local state file could not be read after bounded transient retries."""


LIVE = ("queued", "running", "cancelling")
RUN_STATES = (*LIVE, "complete", "failed", "cancelled", "interrupted")


def read_workspace_state(path, *, attempts=25, retry_delay=0.004):
    if type(attempts) is not int or not 1 <= attempts <= 100:
        raise ValueError("workspace state read attempts")
    if type(retry_delay) not in (int, float) or not 0 <= retry_delay <= 1:
        raise ValueError("workspace state retry delay")
    for attempt in range(attempts):
        try:
            value = read_json(path, limit=65_536)
        except PermissionError as error:
            if attempt + 1 == attempts:
                raise WorkspaceStateUnavailable(
                    "workspace state temporarily unavailable"
                ) from error
            time.sleep(retry_delay * (attempt + 1))
        else:
            if not isinstance(value, dict) or value.get("state") not in RUN_STATES:
                raise ValueError("the state of this run is damaged")
            # No answer can hold everything that a file can.
            workspace_json(value)
            return value


def _started(folder):
    """When a run was started, in nanoseconds, as far as it can be told. An earlier version did
    not note it, but nothing writes these files again."""
    try:
        return int(read_json(folder / "job.json", limit=65_536)["started_ns"])
    except (ValueError, OSError, KeyError, TypeError):
        pass
    for path in (folder / "job.json", folder):
        try:
            return path.stat().st_mtime_ns
        except OSError:
            pass
    return 0


def _stopped(folder, value, result):
    value.update(
        state=result,
        source_binding="provisional_prefix",
        paused=False,
        log_tail_may_exceed_projection=True,
    )
    try:
        value.update(store.recover_prefix(folder))
    except (OSError, ValueError, sqlite3.Error) as error:
        # A worker can die while initializing the database. Never certify
        # the last progress sample as a recovered cursor in that case.
        value.update(error_code="prefix_unavailable", error=str(error)[:256])


class Manager:
    def __init__(
        self,
        capture_root,
        workspace,
        engine=None,
        tshark=None,
        disk_budget=DISK_BUDGET,
        *,
        bundle_engine=None,
        register_map=None,
        capture_point=None,
        session_provider="sqlite",
        shared=None,
        event_layout="legacy",
        decoders=1,
    ):
        self.decoders = decoders
        self.session_provider = session_provider
        self.shared = shared
        self.event_layout = event_layout
        self.archives = store.ArchiveReader()
        self.capture_root = Path(capture_root).resolve(strict=True)
        self.workspace = Path(workspace).resolve()
        if self.workspace == self.capture_root:
            raise ValueError("choose a separate workspace, not the capture directory")
        private(self.workspace)
        (self.workspace / "runs").mkdir(exist_ok=True)
        self.engine = Path(engine).resolve(strict=True) if engine else None
        self.tshark = Path(tshark).resolve(strict=True) if tshark else None
        self.bundle_engine = transactions.configure(self.engine, bundle_engine)
        self.register_map = transactions.configure_map(register_map, capture_point)
        self.disk_budget = disk_budget
        self.children = {}
        self.watchers = []
        self.claims = {}
        self.closing = False
        self.interrupted = set()
        self.terminal_writers = set()
        self.lock = threading.RLock()
        self.replay_idle = threading.Condition(self.lock)
        self.replay_flags = {}
        self.research_lock = threading.Lock()
        self.budget = WorkspaceBudget(self.workspace, disk_budget)
        self.investigation = Endpoint(self)
        owner_claim = self.budget.reserve(self.workspace / OWNER, 20)
        try:
            self.owner = take(self.workspace)
        finally:
            owner_claim.release()
        # This manager owns this workspace exclusively. Interrupted jobs remain
        # inspectable but cannot inherit a successful source binding.
        for p in (self.workspace / "runs").glob("*/state.json"):
            try:
                value = read_workspace_state(p)
                if value["state"] in LIVE:
                    self.interrupted.add(p.parent.name)
                    _stopped(p.parent, value, "interrupted")
                    claim = self.budget.reserve(p.parent, 2 * 65536, entries=1)
                    try:
                        state(p, value)
                    finally:
                        claim.release()
            except (ValueError, OSError, WorkspaceStateUnavailable):
                pass

    def _reap(self):
        """Give back the space of the runs that have ended."""
        with self.lock:
            for job in list(self.claims):
                self._settle(job)

    def _settle(self, job):
        """Once a run has ended and nothing of it is left, note how it ended, and give its space
        back, in this order. Whoever comes first does it all.

        A final state does not say that the process is gone. Without that, and as long as
        `cancel` has something to write, the space stays reserved."""
        with self.lock:
            proc = self.children.get(job)
            if (
                proc is None
                or proc.poll() is None
                or job not in self.claims
                or job in self.terminal_writers
                # Nearly always it is. The others wait for this lock.
                or not proc.cleared(0.05)
            ):
                return
            try:
                self._note_end(job, proc)
            except (ValueError, OSError, WorkspaceStateUnavailable):
                pass  # Whoever asks for its state learns what is wrong with it.
            finally:
                self.claims.pop(job).release()

    def _note_end(self, job, proc):
        """The state of a run whose process is gone. If that could not say how it ended, it
        failed."""
        p = self.path(job)
        with self.lock:
            v = read_workspace_state(p / "state.json")
            if v["state"] not in {"queued", "running"} or job in self.terminal_writers:
                return v
            error = p / "worker.stderr.txt"
            if error.is_file():
                with error.open("rb") as file:
                    detail = file.read(1280).decode("utf-8", errors="replace")[:320]
            else:
                detail = ""
            v.update(
                worker_exit_code=proc.returncode,
                error=detail or "worker exited before completion",
            )
            claim = None if job in self.claims else self.budget.reserve(p, 2 * 65536, entries=1)
            try:
                _stopped(p, v, "failed")
                state(p / "state.json", v)
            finally:
                if claim:
                    claim.release()
        return v

    def _watch(self, job, proc):
        """Settle a run as soon as it ends, also if nobody asks for its state."""
        proc.wait()
        while not proc.cleared() and not self.closing:
            pass  # That waits for some time by itself.
        self._settle(job)

    def _await_terminal_exit(self, job):
        # Preserve the terminal-result -> research UI handoff, while retaining
        # admission until the real child has finished its final cleanup.
        proc = self.children.get(job)
        if proc is not None and proc.poll() is None:
            value = read_workspace_state(self.path(job) / "state.json")
            if value["state"] not in LIVE:
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired as error:
                    raise StorageDenied(
                        "terminal worker has not exited; workspace reservation retained"
                    ) from error
        self._reap()

    def path(self, job):
        if not isinstance(job, str) or not re.fullmatch(r"[0-9a-f]{32}", job):
            raise ValueError("invalid workspace job ID")
        p = self.workspace / "runs" / job
        if p.is_symlink() or not p.is_dir():
            raise ValueError("job not found")
        return p

    def source(self, job):
        """The capture of a job. It is opened below the capture root each time."""
        return Incoming(self.capture_root, read_json(self.path(job) / "job.json")["source"])

    def status(self, job):
        p = self.path(job)
        v = read_workspace_state(p / "state.json")
        proc = self.children.get(job)
        if proc is None and job in self.interrupted and v["state"] in LIVE:
            _stopped(p, v, "interrupted")
        if proc is not None and proc.poll() is not None and v["state"] in {"queued", "running"}:
            self._settle(job)
            v = self._note_end(job, proc)
        self._reap()
        return v

    def jobs(self):
        """The latest runs, the newest first."""
        values = []
        runs = (self.workspace / "runs").iterdir()
        runs = [p for p in runs if re.fullmatch(r"[0-9a-f]{32}", p.name)]
        for p in sorted(runs, key=lambda p: (_started(p), p.name), reverse=True):
            try:
                values.append(self.status(p.name))
            except (ValueError, OSError, WorkspaceStateUnavailable):
                continue
            if len(values) >= 100:
                break
        return values

    def captures(self, after=""):
        # Bounded single-directory listing. Nested files can be selected by an
        # explicitly entered relative path; no uncontrolled recursive traversal.
        rows = []
        examined = 0
        with os.scandir(self.capture_root) as entries:
            for e in entries:
                examined += 1
                if examined > 10000:
                    break
                if e.is_file(follow_symlinks=False) and e.name.lower().endswith(
                    (".pcap", ".pcapng", ".cap")
                ):
                    rows.append(
                        {"path": e.name, "bytes": str(e.stat(follow_symlinks=False).st_size)}
                    )
        rows.sort(key=lambda x: x["path"])
        selected = [r for r in rows if r["path"] > after]
        return {
            "files": selected[:200],
            "has_more": len(selected) > 200,
            "listing_limited": examined > 10000,
        }

    def start(self, relative, mode, profile, layout=None, paused=False):
        if layout is None:
            layout = self.event_layout
        if layout not in providers.LAYOUTS:
            raise ValueError("invalid layout")
        if type(paused) is not bool or (paused and layout != "progressive"):
            raise ValueError("invalid pause request")
        if layout in ("quick", "progressive") and (
            mode != "rust" or self.investigation.bin_dir is None
        ):
            raise ValueError("preview requires native index and session tools")
        if mode not in {"rust", "container"} or profile not in {
            "it-light",
            "it-full",
            "ics-core",
            "ics-full",
        }:
            raise ValueError("invalid mode/profile")
        if mode == "rust" and self.engine is None:
            raise ValueError("Rust engine not configured; build product and launch with --engine")
        with Incoming(self.capture_root, relative).held() as source:
            job = self._launch(source, relative, mode, profile, layout, paused)
        return self.status(job)

    def _launch(self, source, relative, mode, profile, layout, paused):
        """Start a worker for an open capture, which the worker keeps open."""
        preview = layout in ("quick", "progressive")
        with self.lock:
            if self.closing:
                raise StorageDenied("workspace manager is closing")
            self._reap()
            if any(p.poll() is None for p in self.children.values()):
                raise ValueError("one active analysis job allowed; cancel or finish it first")
            job = uuid.uuid4().hex
            p = self.workspace / "runs" / job
            effective = min(self.disk_budget, self.budget.available())
            if preview:
                effective -= quick.REPLAY_PEAK + (16 << 20)
                if effective < 128 << 20:
                    raise StorageDenied("preview requires 128 MiB plus replay headroom")
            if effective < MIN_JOB_BUDGET:
                raise StorageDenied(
                    "insufficient workspace headroom for minimum 512 KiB analysis envelope"
                )
            claim = self.budget.reserve(
                p, effective, entries=64 if preview else 16, kind="job", maximum=MAX_JOBS
            )
            self.claims[job] = claim
            try:
                p.mkdir()
                if paused:
                    (p / "pause.request").touch()
                (p / "job.json").write_bytes(
                    canonical(
                        {
                            "source": relative,
                            "mode": mode,
                            "profile": profile,
                            "layout": layout,
                            "disk_budget": str(effective),
                            "started_ns": str(time.time_ns()),
                        }
                    )
                    + b"\n"
                )
                state(
                    p / "state.json",
                    {
                        "id": job,
                        "state": "queued",
                        "layout": layout,
                        "source_name": source.name,
                        "source_bytes": str(source.stat().st_size),
                        "mode": mode,
                        "source_binding": "provisional",
                        "packets": "0",
                        "events": "0",
                        "disk_budget": str(effective),
                    },
                )
                cmd = [
                    sys.executable,
                    "-m",
                    "tools.desktop.worker",
                    str(p),
                    os.fspath(source),
                    f"--source-name={source.name}",
                    "--mode",
                    mode,
                    "--layout",
                    layout,
                    "--profile",
                    profile,
                    "--disk-budget",
                    str(effective),
                ]
                if self.engine:
                    cmd += ["--engine", str(self.engine)]
                env = {
                    **os.environ,
                    "PYTHONPATH": str(ROOT),
                    "PYTHONUNBUFFERED": "1",
                    "PYTHONDONTWRITEBYTECODE": "1",
                }
                flags = (
                    {"start_new_session": True}
                    if os.name == "posix"
                    else {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
                )
                process = subprocess.Popen(
                    cmd,
                    cwd=ROOT,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    shell=False,
                    **inherited(source),
                    **flags,
                )
                proc = self.children[job] = RunProcess(process)
                watcher = threading.Thread(
                    target=self._watch, args=(job, proc), name="run", daemon=True
                )
                try:
                    watcher.start()
                except RuntimeError as error:
                    raise OSError("the system has no room for another thread") from error
            except Exception:
                if proc := self.children.get(job):
                    # Nobody would notice its end.
                    proc.kill()
                    proc.wait(timeout=10)
                    self._settle(job)
                else:
                    # Partial metadata stays retained and is charged by the next census.
                    self.claims.pop(job).release()
                    self.interrupted.add(job)
                raise
            self.watchers = [one for one in self.watchers if one.is_alive()] + [watcher]
        return job

    def cancel(self, job):
        p = self.path(job)
        replacement = None
        with self.lock:
            proc = self.children.get(job)
            for flag, owner in self.replay_flags.items():
                if owner == job:
                    flag.set()
            if job in self.terminal_writers:
                raise StorageDenied("job cancellation already owned")
            active = proc is not None and proc.poll() is None
            if active:
                # Arm the manager's write owner before any child can cross its
                # exit cut. _reap must retain this job's peak through publication.
                if job not in self.claims:
                    replacement = self.budget.reserve(p, 2 * 65536 + 7, entries=2)
                self.terminal_writers.add(job)
                try:
                    # Persistent request reaches the worker watchdog even if a
                    # Windows console event is unavailable. No user PID is used.
                    try:
                        with (p / "cancel.request").open("xb") as request:
                            request.write(b"cancel\n")
                    except FileExistsError:
                        pass
                except BaseException:
                    self.terminal_writers.remove(job)
                    if replacement:
                        replacement.release()
                    raise
        if active:
            try:
                proc.stop()
                # Waiting never holds the manager lock. Other HTTP readers and
                # admissions can proceed, while this exact peak stays owned.
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)
                proc.cleared()
                with self.lock:
                    value = read_workspace_state(p / "state.json")
                    _stopped(p, value, "cancelled")
                    state(p / "state.json", value)
            finally:
                with self.lock:
                    self.terminal_writers.remove(job)
                    if replacement:
                        replacement.release()
                    self._reap()
        else:
            self._reap()
        return self.status(job)

    def close(self):
        with self.lock:
            self.closing = True
            for flag in self.replay_flags:
                flag.set()
            if not self.replay_idle.wait_for(lambda: not self.replay_flags, timeout=10):
                raise StorageDenied("session replay still active; owner marker retained")
        self.investigation.close()
        self.archives.close()
        failed = None
        for job, proc in list(self.children.items()):
            if proc.poll() is None:
                try:
                    self.cancel(job)
                except Exception as error:
                    failed = error  # That only matters if the run goes on.
        for watcher in self.watchers:
            watcher.join(10)
        self._reap()
        if self.budget.reservations:
            raise failed or StorageDenied("workspace writers still active; owner marker retained")
        self.owner.release()

    def research_path(self, job, rid):
        if not isinstance(rid, str) or not re.fullmatch(r"[0-9a-f]{32}", rid):
            raise ValueError("invalid interpretation ID")
        p = self.path(job) / "research" / rid
        if p.is_symlink() or not p.is_dir():
            raise ValueError("interpretation not found")
        return p

    def save_research(self, job, result, *, _claim=None):
        if _claim is None:
            self._await_terminal_exit(job)
        # Validate and size the exact representation before creating anything.
        parent = self.path(job) / "research"
        rid = _claim.path.name if _claim else uuid.uuid4().hex
        p = parent / rid
        artifacts = result.get("artifacts", {})
        if not isinstance(artifacts, dict) or len(artifacts) > 3:
            raise ValueError("tool artifact budget")
        payloads = {}
        for name, raw in artifacts.items():
            if (
                name not in {"stdout", "stderr", "version"}
                or not isinstance(raw, bytes)
                or len(raw) > 8 * 1024 * 1024
            ):
                raise ValueError("tool artifact budget")
            payloads[name + ".bin"] = raw
        if result.get("snapshot"):
            raw = canonical(result["snapshot"]) + b"\n"
            if len(raw) > 8 * 1024 * 1024:
                raise ValueError("interpretation byte budget")
            payloads["interpretation.json"] = raw
        receipt = {k: v for k, v in result.items() if k not in {"snapshot", "artifacts"}}
        receipt["id"] = rid
        if result.get("snapshot"):
            receipt["producer"] = result["snapshot"]["producer"]
        raw = canonical(receipt) + b"\n"
        if len(raw) > 65536:
            raise ValueError("research receipt byte budget")
        payloads["receipt.json"] = raw
        peak = sum(map(len, payloads.values()))
        with self.lock:
            if self.closing and _claim is None:
                raise StorageDenied("workspace manager is closing")
            self._reap()
            claim = _claim or self.budget.reserve(
                p, peak, entries=len(payloads) + 2, kind="research", maximum=MAX_RESEARCH
            )
        try:
            if peak > claim.peak:
                raise StorageDenied("research result exceeds admitted envelope")
            parent.mkdir(exist_ok=True)
            p.mkdir()
            # Receipt is last; a failed publication retains partial evidence.
            for name, raw in payloads.items():
                with (p / name).open("xb") as file:
                    file.write(raw)
            self.budget.register_research(job, rid)
            return receipt
        finally:
            if _claim is None:
                claim.release()

    def transactions(self, job, data, *, check):
        if self.bundle_engine is None:
            raise ValueError("bundle engine not configured")
        omitted, selected, request = transactions.request(
            data, check=check, register_map=self.register_map
        )
        self._await_terminal_exit(job)
        if not self.research_lock.acquire(blocking=False):
            raise ValueError("research job already running")
        try:
            status = self.status(job)
            with self.lock:
                if self.closing:
                    raise StorageDenied("workspace manager is closing")
                path = self.path(job) / ("check-" + uuid.uuid4().hex + ".json")
                claim = self.budget.reserve(path, len(request or b""), entries=int(check))
            try:
                if not check:
                    with self.source(job).held() as source:
                        return transactions.run(
                            self.bundle_engine, source, status, omitted, None, selected
                        )
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                try:
                    with os.fdopen(fd, "wb") as out:
                        out.write(request)
                    with self.source(job).held() as source:
                        return transactions.run(
                            self.bundle_engine, source, status, omitted, path, selected
                        )
                finally:
                    path.unlink(missing_ok=True)
            finally:
                claim.release()
        finally:
            self.research_lock.release()

    def run_research(self, job, adapter):
        if adapter not in {"container", "product", "tshark"}:
            raise ValueError("adapter not allowed")
        self._await_terminal_exit(job)
        if not self.research_lock.acquire(blocking=False):
            raise ValueError("research job already running")
        claim = None
        try:
            with self.lock:
                if self.closing:
                    raise StorageDenied("workspace manager is closing")
                self._reap()
                p = self.path(job) / "research" / uuid.uuid4().hex
                claim = self.budget.reserve(
                    p, 32 * 1024 * 1024 + 65536, entries=7, kind="research", maximum=MAX_RESEARCH
                )
            binary = (
                self.engine
                if adapter == "product"
                else self.tshark
                if adapter == "tshark"
                else None
            )
            with self.source(job).held() as source:
                result = adapters.run_adapter(adapter, source, binary, timeout=30)
            return self.save_research(job, result, _claim=claim)
        finally:
            if claim:
                claim.release()
            self.research_lock.release()

    def import_research(self, job, value):
        validate_interpretation(value)
        with self.source(job).held() as source:
            identity = file_identity(source)
        if value["source"] != identity:
            raise ValueError("import source identity does not match selected capture")
        return self.save_research(
            job,
            {
                "status": "IMPORTED_UNTRUSTED_INTERPRETATION",
                "snapshot": value,
                "authorship_authenticated": False,
            },
        )

    def research_page(self, job, after="", limit=100):
        self.path(job)
        if not isinstance(after, str) or (after and not re.fullmatch(r"[0-9a-f]{32}", after)):
            raise ValueError("invalid research cursor")
        if isinstance(limit, str) and limit.isascii() and limit.isdecimal() and len(limit) <= 3:
            limit = int(limit)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("research page size outside 1..100")
        keys, more = self.budget.research_keys(job, after, limit)
        rows = []
        errors = []
        for rid in keys:
            try:
                row = read_json(self.research_path(job, rid) / "receipt.json", limit=65536)
                if not isinstance(row, dict) or row.get("id") != rid:
                    raise ValueError("research receipt identity")
                rows.append(row)
            except (ValueError, OSError):
                errors.append({"id": rid, "error": "research receipt unavailable or malformed"})
        return {
            "interpretations": rows,
            "errors": errors,
            "has_more": more,
            "next": keys[-1] if keys else after,
            "examined": len(keys),
            "limit": limit,
            "listing_limited": False,
        }

    def list_research(self, job):
        return self.research_page(job)["interpretations"]

    def interpretations(self, job, left, right):
        return [
            read_json(self.research_path(job, rid) / "interpretation.json") for rid in (left, right)
        ]

    def export_bundle(self, job, left, right, include_raw):
        if include_raw is not True:
            raise ValueError(
                "explicit acknowledgement required: bundle includes original captured bytes"
            )
        self._await_terminal_exit(job)
        a, b = self.interpretations(job, left, right)
        folder = self.path(job) / "exports"
        name = uuid.uuid4().hex + ".zip"
        specs = [
            {
                "id": "independent-evidence-policy-v1",
                "section": "docs/adr/0001-evidence-policy.md",
                "basis": "research_question",
                "requirement": (
                    "Adjudicate this disagreement from exact captured bytes and applicable "
                    "primary specifications. No implementation is presumed correct."
                ),
            }
        ]
        with self.lock:
            if self.closing:
                raise StorageDenied("workspace manager is closing")
            self._reap()
            # The ZIP producer stages, then hardlinks its final name. Count both
            # names plus compression/container overhead until cleanup completes.
            claim = self.budget.reserve(folder, 2 * (bundle.MAX_BUNDLE + 1024 * 1024), entries=3)
            if folder.exists():
                count = 0
                with os.scandir(folder) as iterator:
                    for _ in iterator:
                        count += 1
                        if count >= MAX_EXPORTS:
                            claim.release()
                            raise StorageDenied("export retention count budget")
        try:
            folder.mkdir(exist_ok=True)
            with self.source(job).held() as source:
                proof = bundle.create(folder / name, source, a, b, specifications=specs)
            return {"name": name, "proof": proof, "contains_raw_capture": True}
        finally:
            claim.release()


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, address, manager, research_root=ROOT):
        if address[0] != "127.0.0.1":
            raise ValueError("desktop server requires IPv4 loopback")
        self.manager = manager
        self.research_root = Path(research_root)
        self.token = secrets.token_urlsafe(32)
        self.requests_gate = threading.BoundedSemaphore(12)
        super().__init__(address, Handler)

    @property
    def origin(self):
        return "http://127.0.0.1:" + str(self.server_address[1])

    def research_catalog(self):
        """The research case catalog, or None: the catalog is an optional part of a checkout."""
        path = self.research_root / cases.CATALOG
        return path if path.is_file() else None


class Handler(BaseHTTPRequestHandler):
    server_version = "PCAPEvidenceLocal/1"

    def setup(self):
        super().setup()
        self.connection.settimeout(35)

    def log_message(self, *_):
        pass  # No capture paths/tokens in HTTP access logs.

    def output(self, value, code=200, ctype="application/json"):
        workspace = self.path.startswith(WORKSPACE_PREFIX)
        encode = workspace_json if workspace else canonical
        raw = encode(value) if ctype == "application/json" else value
        if len(raw) > HTTP_BYTES and ctype != "application/zip":
            if workspace:
                raise Problem("response_too_large", "response", "narrow_selection")
            raise ValueError("response byte budget")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            (
                "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                "img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
            ),
        )
        try:
            self.end_headers()
            self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError):
            # A cancelled browser request cannot receive a second error response.
            self.close_connection = True

    def do_GET(self):
        self.handle_request(False)

    def do_POST(self):
        self.handle_request(True)

    def refuse(self, status, message, code, action):
        if self.path.startswith(WORKSPACE_PREFIX):
            self.output(Problem(code, "request", action).as_dict(), status)
        else:
            self.output({"error": message}, status)

    def handle_request(self, post):
        if not self.server.requests_gate.acquire(blocking=False):
            self.refuse(429, "request concurrency budget", "request_concurrency_limit", "retry")
            return
        try:
            expected = "127.0.0.1:" + str(self.server.server_address[1])
            if self.headers.get_all("Host", []) != [expected]:
                raise RequestDenied("invalid loopback Host")
            origins = self.headers.get_all("Origin", [])
            if origins and origins != [self.server.origin]:
                raise RequestDenied("cross-origin request rejected")
            path = urllib.parse.urlsplit(self.path).path
            if not path.startswith("/api/"):
                if post:
                    raise ValueError("static endpoint is read-only")
                if path == "/favicon.ico":
                    return self.output(b"", 204, "image/x-icon")
                if path not in STATIC:
                    raise ValueError("not found")
                name = STATIC[path]
                self.output((WEB / name).read_bytes(), ctype=CONTENT_TYPES[Path(name).suffix])
                return
            supplied = self.headers.get("Authorization", "")
            if (
                len(self.headers.get_all("Authorization", [])) != 1
                or not supplied.isascii()
                or not secrets.compare_digest(supplied, "Bearer " + self.server.token)
            ):
                raise RequestDenied("session authorization required")
            if path.startswith(WORKSPACE_PREFIX) and (not post or self.path != path):
                raise Problem("invalid_request", "request", "check_request")
            if post:
                if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                    raise ValueError("JSON request required")
                lengths = self.headers.get_all("Content-Length", [])
                if (
                    len(lengths) != 1
                    or not lengths[0].isascii()
                    or not lengths[0].isdecimal()
                    or "Transfer-Encoding" in self.headers
                ):
                    raise ValueError("request body budget")
                n = int(lengths[0])
                limit = (
                    transactions.REQUEST_BYTES
                    if path in (transactions.BUILD, transactions.CHECK)
                    else HTTP_BYTES
                )
                if not 0 < n <= limit:
                    if path.startswith(WORKSPACE_PREFIX) and n > limit:
                        raise Problem("request_too_large", "request", "reduce_request")
                    raise ValueError("request body budget")
                raw = self.rfile.read(n)
                if len(raw) != n:
                    raise ValueError("incomplete request body")
                data = decode_json(raw)
                if not isinstance(data, dict):
                    raise ValueError("object request required")
            else:
                parsed = urllib.parse.parse_qs(
                    urllib.parse.urlsplit(self.path).query,
                    keep_blank_values=path == "/api/query",
                    max_num_fields=20,
                )
                if any(len(v) != 1 for v in parsed.values()):
                    raise ValueError("duplicate query field")
                data = {k: v[0] for k, v in parsed.items()}
            value = self.route(path, data, post)
            if value is not None:
                self.output(value)
        except RequestDenied as e:
            self.refuse(403, str(e), "access_denied", "reopen_workbench")
        except Problem as e:
            self.output(e.as_dict(), 400)
        except WorkspaceStateUnavailable:
            self.output({"error": "workspace state temporarily unavailable"}, 503)
        except PermissionError:
            self.refuse(
                503, "local resource access temporarily unavailable", "access_unavailable", "retry"
            )
        except (ValueError, OSError, KeyError, sqlite3.Error) as e:
            self.refuse(400, str(e)[:320], "invalid_request", "check_request")
        finally:
            self.server.requests_gate.release()

    def route(self, path, d, post):
        m = self.server.manager
        if path.startswith(WORKSPACE_PREFIX) and post:
            return m.investigation.call(path.removeprefix(WORKSPACE_PREFIX), d)
        if path == "/api/config":
            return {
                "workspace_available": m.investigation.bin_dir is not None,
                "recorders": len(m.investigation.recorders),
                "engine_available": m.engine is not None,
                "bundle_available": m.bundle_engine is not None,
                "register_map": m.register_map.public() if m.register_map else None,
                "tshark_available": m.tshark is not None,
                "modes": ["container", "rust"],
                "event_layout": m.event_layout,
                "root_label": m.capture_root.name,
                "trust_model": "independent_engine_external_views_never_consensus",
                "research_catalog_available": self.server.research_catalog() is not None,
            }
        if path == "/api/captures" and not post:
            return m.captures(d.get("after", ""))
        if path == "/api/jobs" and not post:
            return {"jobs": m.jobs()}
        if path == "/api/storage" and not post:
            return m.budget.status()
        if path == "/api/start" and post:
            return m.start(
                d["capture"],
                d["mode"],
                d.get("profile", "ics-full"),
                d.get("layout"),
                d.get("paused", False),
            )
        if path in ("/api/catalog", "/api/audit") and not post:
            catalog = self.server.research_catalog()
            if catalog is None:
                raise ValueError("research catalog is not part of this installation")
            if path == "/api/catalog":
                return read_json(catalog)
            return cases.audit(self.server.research_root)
        job = d.get("job")
        folder = m.path(job)
        if path in (transactions.BUILD, transactions.CHECK) and post:
            return m.transactions(job, d, check=path == transactions.CHECK)
        if path == "/api/status" and not post:
            return m.status(job)
        if path == "/api/cancel" and post:
            return m.cancel(job)
        if path == "/api/pause" and post:
            with m.lock:
                status = m.status(job)
                if (
                    status.get("layout") != "progressive"
                    or status["state"] not in ("running", "queued")
                    or type(d.get("paused")) is not bool
                ):
                    raise ValueError("progressive decoder is not running")
                if d["paused"]:
                    (folder / "pause.request").touch()
                else:
                    (folder / "pause.request").unlink(missing_ok=True)
                return dict(requested=d["paused"])
        if path in ("/api/quick", "/api/decode"):
            status = m.status(job)
            pin = d.get("snapshot")
            # A first-page GET may still be in flight when the native index replaces it.
            prefix = pin == status.get("prefix_snapshot")
            if (
                not pin
                or (prefix and (post or path != "/api/quick"))
                or (not prefix and pin != status.get("preview", {}).get("snapshot"))
            ):
                raise ValueError("preview unavailable or changed")
            if path == "/api/quick" and not post:
                return quick.page(
                    folder,
                    m.source(job),
                    pin,
                    d.get("after", "0"),
                    d.get("frame"),
                    d.get("unassigned") == "1",
                    d.get("start", "0"),
                    d.get("view", "packets"),
                    d.get("session"),
                )
            if path == "/api/decode" and post:
                return quick.decode(m, job, pin, d["session"])

        def archive():
            return store.ArchiveTarget(event_archive.current(folder), m.archives)

        if path == "/api/overview" and not post:
            return store.overview(archive())
        if path == "/api/frames" and not post:
            return frames.page(archive(), {k: v for k, v in d.items() if k != "job"})
        if path == "/api/query" and not post:
            return store.query(archive(), {k: v for k, v in d.items() if k != "job"})
        if path == "/api/event" and not post:
            return store.detail(archive(), d["sequence"])
        if path == "/api/packet" and not post:
            return store.packet_bytes(
                archive(),
                m.source(job),
                d["frame"],
                int(d.get("start", "0")),
                int(d.get("count", "256")),
            )
        if path == "/api/reverse" and not post:
            return store.reverse(
                archive(),
                d["frame"],
                int(d["start"]),
                int(d["end"]),
                d.get("after", "0"),
            )
        if path == "/api/timeline" and not post:
            return store.timeline(archive(), d.get("after", "0"))
        if path == "/api/research/list" and not post:
            return m.research_page(job, d.get("after", ""), d.get("limit", 100))
        if path == "/api/research/run" and post:
            return m.run_research(job, d["adapter"])
        if path == "/api/research/import" and post:
            return m.import_research(job, d["interpretation"])
        if path == "/api/research/compare" and post:
            return compare_fields(*m.interpretations(job, d["left"], d["right"]))
        if path == "/api/research/export" and post:
            return m.export_bundle(job, d["left"], d["right"], d.get("include_raw_capture"))
        if path == "/api/research/download" and not post:
            name = d["name"]
            if not re.fullmatch(r"[0-9a-f]{32}\.zip", name):
                raise ValueError("invalid export ID")
            p = folder / "exports" / name
            if p.is_symlink() or p.stat().st_size > 96 * 1024 * 1024:
                raise ValueError("export budget/path")
            # One bounded local artifact. JSON routes never serve arbitrary paths.
            self.output(p.read_bytes(), ctype="application/zip")
            return None
        raise ValueError("unknown API route or method")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--capture-root", type=Path, required=True)
    p.add_argument("--workspace", type=Path, required=True)
    p.add_argument("--engine", type=Path)
    p.add_argument(
        "--bundle-engine", type=Path, help="pcap-bundle executable (default beside --engine)"
    )
    p.add_argument(
        "--register-map",
        type=Path,
        help="operator map offered for explicit selection in the transaction view",
    )
    p.add_argument("--capture-point", help="observation point for --register-map (default local)")
    p.add_argument("--tshark", type=Path)
    p.add_argument("--port", type=int, default=0)
    p.add_argument("--disk-budget", type=int, default=DISK_BUDGET)
    p.add_argument("--profile", type=Path)
    p.add_argument(
        "--follow",
        action="append",
        default=[],
        metavar="DESCRIPTION",
        help="import what a recorder writes, as described in this file below the capture root",
    )
    helpers.option(p)
    a = p.parse_args()
    if not 0 <= a.port <= 65535 or a.disk_budget < 1024 * 1024:
        raise ValueError("invalid port/budget")
    interruptible()
    private_files()
    m = Manager(
        a.capture_root,
        a.workspace,
        a.engine,
        a.tshark,
        a.disk_budget,
        bundle_engine=a.bundle_engine,
        register_map=a.register_map,
        capture_point=a.capture_point,
        decoders=a.decoders,
        **providers.load(a.profile),
    )
    server = Server(("127.0.0.1", a.port), m)
    if a.follow and m.investigation.bin_dir is None:
        raise ValueError("--follow needs --engine")
    for path in a.follow:
        m.investigation.follow(path)
    print(server.origin + "/#token=" + server.token, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        m.close()
        server.server_close()


if __name__ == "__main__":
    main()
