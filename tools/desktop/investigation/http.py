"""Bind one offline investigation service to a desktop manager's ownership lifetime."""

from __future__ import annotations

import os
import threading
import time

from ..follow import Loop
from ..storage import StorageDenied
from ..workspace import Workspace
from .common import BINARIES, Problem

PREFIX = "/api/workspace/"
HTTP_BYTES = 8 << 20
OPERATIONS = frozenset(
    (
        "status",
        "init",
        "import",
        "refresh",
        "query",
        "quality",
        "question",
        "question-preview",
        "correlate-sensors",
        "sensor-correlation",
        "sensor-correlations",
        "baseline-run",
        "baseline-review",
        "case-export",
        "import-observations",
        "list-observations",
        "read-observations",
        "evidence-export",
        "baseline-open",
        "baseline-diff",
        "resolve-evidence-link",
        "read-evidence-export",
        "topology",
        "graph-query",
        "timeline",
        "timeline-page",
        "timeline-point",
        "annotations",
        "annotate",
        "endpoints",
        "quality-diff",
        "search-transactions",
        "search-sessions",
        "publish-sessions",
        "open-job",
        "open",
        "evidence",
        "replay",
        "unassigned",
        "cancel",
    )
)


def binaries(engine):
    """Only siblings of the operator's configured executable may enable the service."""
    if engine is None:
        return None
    suffix = ".exe" if os.name == "nt" else ""
    for name in BINARIES:
        path = engine.with_name(name + suffix)
        if path.is_symlink() or not path.is_file() or not os.access(path, os.X_OK):
            return None
    return engine.parent


class Endpoint:
    def __init__(self, manager):
        self.manager = manager
        self.bin_dir = binaries(manager.engine)
        self.service = None
        self.active = 0
        self.idle = threading.Condition(manager.lock)
        self.recorders = {}
        self.loops = []

    def follow(self, path):
        """Keep up with a recorder for as long as the server runs."""
        if path in self.recorders:
            return
        self.recorders[path] = seen = dict(report=None, told=None, began=None)

        def step(request):
            seen["began"] = time.monotonic()
            try:
                return self._run("follow", request, background=True)
            finally:
                seen["began"] = None

        def tell(report):
            seen.update(report=report, told=time.monotonic())

        loop = Loop(step, path, tell=tell)
        thread = threading.Thread(target=loop.run, name="follow", daemon=True)
        self.loops.append((loop, thread))
        thread.start()

    def _following(self):
        """The last report for each recorder, without the details of its last step. A report
        says nothing about a step that still runs, or that waits for a person's work."""
        now = time.monotonic()

        def row(path, report, told, began):
            return dict(
                path=path,
                report=report and {k: v for k, v in report.items() if k != "done"},
                seconds_since_report=None if told is None else round(max(0, now - told), 3),
                seconds_in_step=None if began is None else round(max(0, now - began), 3),
            )

        return dict(recorders=[row(path, **seen) for path, seen in list(self.recorders.items())])

    def call(self, operation, request):
        if operation == "recorders":
            return self._following()
        if operation not in OPERATIONS:
            raise Problem("invalid_operation", "request", "check_request")
        if operation in ("baseline-run", "evidence-export"):
            bound = HTTP_BYTES
            limits = request.get("limits", {})
            if not isinstance(limits, dict) or type(limits.get("output_bytes", bound)) is not int:
                raise Problem("invalid_request", "limits", "check_request")
            output = min(bound, limits.get("output_bytes", bound))
            request = dict(request, limits=dict(limits, output_bytes=output))
        if operation == "open":
            # A session can hold more than one response may.
            request = {"offset": 0} | request
        if operation == "case-export":
            # The browser may pin one baseline or sensor citation, never arbitrary paths.
            items = request.get("selections")
            if (
                request.keys() != {"snapshot", "selections", "include_raw_bytes"}
                or not isinstance(items, list)
                or len(items) != 1
                or not isinstance(items[0], dict)
                or not any(
                    items[0].keys() == {"link", "bundle_sha256", kind}
                    and isinstance(items[0][kind], dict)
                    for kind in ("baseline", "correlation")
                )
            ):
                raise Problem("invalid_request", "case", "check_request")
        return self._run(operation, request)

    def _run(self, operation, request, **options):
        if self.bin_dir is None:
            raise Problem("workspace_unavailable", "engine", "configure_engine")
        with self.idle:
            if self.manager.closing:
                raise Problem("workspace_closing", "workspace", "reopen_workspace")
            if self.service is None:
                budget = self.manager.disk_budget
                service = Workspace(
                    self.manager.workspace,
                    self.manager.capture_root,
                    self.bin_dir,
                    # A quarter of a large budget stays free for the packet inspector.
                    max_bytes=max(min(budget, 1 << 30), budget * 3 // 4),
                    budget=self.manager.budget,
                    session_provider=self.manager.session_provider,
                    shared=self.manager.shared,
                    decoders=self.manager.decoders,
                )
                service.recover(self.manager.owner)
                self.service = service
            self.active += 1
        # The service owns operation admission, including concurrent cancellation.
        try:
            result = self.service.call(operation, request, **options)
            if operation in ("evidence-export", "case-export", "publish-sessions"):
                return dict(result, snapshot=request["snapshot"])
            return result
        finally:
            with self.idle:
                self.active -= 1
                self.idle.notify_all()

    def close(self):
        # Manager.closing has already stopped admission. Do not release the
        # manager's owner marker while a service call can still publish data.
        for loop, _ in self.loops:
            loop.stopped.set()
        with self.idle:
            active = self.active
        if active:
            self.service.shutdown()
        with self.idle:
            if not self.idle.wait_for(lambda: self.active == 0, timeout=10):
                raise StorageDenied("workspace calls still active; owner marker retained")
        for _, thread in self.loops:
            thread.join(10)
        if self.service:
            self.service.close()
