"""Bind one offline investigation service to a desktop manager's ownership lifetime."""

from __future__ import annotations

import os
import threading
import time

from ..follow import Loop
from ..storage import StorageDenied
from ..workspace import Workspace
from .common import BINARIES, Problem, need

PREFIX = "/api/workspace/"
HTTP_BYTES = 8 << 20
OPERATIONS = frozenset(
    (
        "status",
        "storage",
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
        "case-import",
        "case-list",
        "case-preview",
        "case-revise",
        "case-verify",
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
        "repair-input",
        "open-job",
        "open",
        "session-parts",
        "session-packets",
        "evidence",
        "replay",
        "unassigned",
        "cancel",
    )
)


# What the browser may ask of a case: the fields that it must and may give. It names a case by
# its digest and a package to import by a path below the capture root, never another file.
# It saves only what a preview has shown before, with an answer to each question.
CASES = {
    "case-export": (
        {"snapshot", "selections", "mode", "annotations", "contents_sha256"},
        {"include_raw_bytes", "note"},
    ),
    "case-preview": ({"snapshot", "selections", "mode", "annotations"}, set()),
    "case-import": ({"path"}, {"expected_manifest_sha256"}),
    "case-list": (set(), {"offset"}),
    "case-revise": ({"manifest_sha256", "note"}, set()),
    "case-verify": ({"manifest_sha256"}, {"pin"}),
}


def _case(operation, request):
    must, may = CASES[operation]
    need(must <= request.keys() <= must | may, "case")
    if operation in ("case-export", "case-preview"):
        # One transaction, the search that it came from, and what cites it.
        items = request["selections"]
        need(isinstance(items, list) and len(items) == 1 and isinstance(items[0], dict), "case")
        need({"link", "bundle_sha256"} <= items[0].keys(), "case")
        more = items[0].keys() - {"link", "bundle_sha256", "query"}
        need(len(more) <= 1 and more <= {"analysis_key", "baseline", "correlation"}, "case")
        for kind in items[0].keys() & {"baseline", "correlation", "query"}:
            need(isinstance(items[0][kind], dict), "case")


def _counted(finding):
    """How many packets were checked. One response could not name all of a long session."""
    result = {k: v for k, v in finding.items() if k != "coordinates"}
    result["packets"] = len(finding["coordinates"])
    if "transactions" in finding:
        result["transactions"] = [_counted(item) for item in finding["transactions"]]
    return result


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
        says nothing about a step that still runs, or that waits for a person's work. So which
        snapshot is the current one comes from the workspace itself, and not from any of them."""
        now = time.monotonic()

        def row(path, report, told, began):
            return dict(
                path=path,
                report=report and {k: v for k, v in report.items() if k != "done"},
                seconds_since_report=None if told is None else round(max(0, now - told), 3),
                seconds_in_step=None if began is None else round(max(0, now - began), 3),
            )

        found = dict(
            recorders=[row(path, **seen) for path, seen in list(self.recorders.items())],
            snapshot=None,
            error=None,
        )
        if self.service is not None:
            try:
                state = self.service.repo.published()
                found["snapshot"] = state and state["current_snapshot"]
            except Problem as problem:
                found["error"] = problem.as_dict()
        return found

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
        if operation in CASES:
            _case(operation, request)
        result = self._run(operation, request)
        if operation in ("case-import", "case-verify"):
            return dict(result, findings=[_counted(item) for item in result["findings"]])
        return result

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
