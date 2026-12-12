"""Bind one offline investigation service to a desktop manager's ownership lifetime."""

from __future__ import annotations

import os
import threading

from ..storage import StorageDenied
from ..workspace import Workspace
from .common import BINARIES, Problem

PREFIX = "/api/workspace/"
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
        "sensor-correlation",
        "baseline-open",
        "baseline-diff",
        "resolve-evidence-link",
        "read-evidence-export",
        "topology",
        "timeline",
        "timeline-page",
        "timeline-point",
        "annotations",
        "quality-diff",
        "search-transactions",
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

    def call(self, operation, request):
        if operation not in OPERATIONS:
            raise Problem("invalid_operation", "request", "check_request")
        if self.bin_dir is None:
            raise Problem("workspace_unavailable", "engine", "configure_engine")
        with self.idle:
            if self.manager.closing:
                raise Problem("workspace_closing", "workspace", "reopen_workspace")
            if self.service is None:
                self.service = Workspace(
                    self.manager.workspace,
                    self.manager.capture_root,
                    self.bin_dir,
                    max_bytes=min(self.manager.disk_budget, 1 << 30),
                    budget=self.manager.budget,
                )
            self.active += 1
        # The service owns operation admission, including concurrent cancellation.
        try:
            return self.service.call(operation, request)
        finally:
            with self.idle:
                self.active -= 1
                self.idle.notify_all()

    def close(self):
        # Manager.closing has already stopped admission. Do not release the
        # manager's owner marker while a service call can still publish data.
        with self.idle:
            if not self.active:
                return
        self.service.call("cancel", {})
        with self.idle:
            if not self.idle.wait_for(lambda: self.active == 0, timeout=10):
                raise StorageDenied("workspace calls still active; owner marker retained")
