"""Local workspace operations shared by the CLI and the desktop HTTP server."""

import argparse
import errno
import re
import sys
import threading
from concurrent.futures import Future
from contextlib import contextmanager
from pathlib import Path

from .investigation import (
    case_operations,
    drilldown,
    job_store,
    parts,
    quality,
    recovery,
    replay,
    repository,
    snapshots,
    views,
)
from .investigation.common import (
    MAX_BYTES,
    MAX_DOC,
    MAX_LINES,
    MAX_RESULT,
    MAX_SOURCE,
    MIB,
    RESULT_PEAK,
    Native,
    Problem,
    canonical,
    check_cancel,
    digest,
    parse,
)
from .investigation.ingest import SEARCH_FLAGS
from .investigation.question_provider import QuestionProvider
from .storage import (
    DISK_BUDGET,
    StorageDenied,
    WorkspaceBudget,
    WorkspaceBusy,
    census,
    interruptible,
    ownership,
    private,
    private_files,
)

PROFILE = dict(name="offline", search=SEARCH_FLAGS, export=drilldown.LIMITS)
# At least. A large import takes three times its captures: its copy, the index and sorting.
IMPORT_PEAK = 8 * MAX_BYTES
# One file of a rotation leaves 21 files and directories.
IMPORT_ENTRIES = 32
# What the lines of the most connections add: in the index, its copy and sorting.
SESSIONS_PEAK = 8 * MAX_LINES
EXPORT_PEAK = 4 * MAX_DOC
REQUEST_LIMIT = 8 * MIB
_DIGEST = re.compile(rb'"([0-9a-f]{64})"')


def _denied():
    return Problem("workspace_disk_budget", "workspace", "free_space_or_raise_budget")


class Workspace:
    """The caller owns the workspace lock. Cancellation uses a separate control path."""

    def __init__(
        self,
        root,
        capture_root,
        bin_dir,
        *,
        max_bytes=DISK_BUDGET,
        budget=None,
        session_provider="sqlite",
        shared=None,
        question_provider: QuestionProvider | None = None,
    ):
        root = Path(root).resolve()
        private(root)
        from .investigation.session_index import bind, validate_provider

        self.session_provider = validate_provider(session_provider)
        self.shared = shared
        bind(self)
        self.question_provider = question_provider
        self.capture_root = Path(capture_root).resolve(strict=True)
        self.repo = repository.Repository(root)
        self.budget = budget or WorkspaceBudget(root, max_bytes)
        self.limit = max_bytes
        self.native = Native(bin_dir, threading.Event())
        self.parts = parts.Plans(self.native)
        self.quality = quality.Passes()
        self.repo.before_publish = lambda: self.native.check_space()
        self.control = threading.Lock()
        self.active = False
        self.closing = False
        self.replays = None
        self.session_index = None
        self.pending = None
        self.named = frozenset()

    def _make_room(self, peak, entries):
        """Drop old replay results rather than refuse the operation."""
        if not (self.repo.path / "results").is_dir():
            return
        size, entries = self.budget.short(peak, entries)
        # The investigation may have only a share of the budget.
        size = max(size, census(self.repo.path).bytes + peak - self.limit)
        if max(size, entries) > 0:
            job_store.Store(self.repo.path).reclaim(
                size, entries, snapshots.executable_hashes(self.native.paths), self.named
            )

    @contextmanager
    def reserve(self, peak, entries=2048, *, frees=False):
        """Admit a writer. One that frees space is admitted even where there is none left."""
        if not frees:
            self._make_room(peak, entries)
        claim = self.budget.reserve(self.repo.path, peak, entries=entries, frees=frees)

        def check_space():
            check_cancel(self.native.flag)
            if self.repo.path.exists():
                now = census(self.repo.path)
                if now.bytes > claim.basis + peak - 256:
                    raise _denied()

        try:
            if claim.basis + peak > self.limit and not frees:
                raise _denied()
            self.native.check_space = check_space
            yield
        finally:
            self.native.check_space = lambda: None
            claim.release()

    def recover(self, owner):
        recovery.after(owner, self.repo)

    def shutdown(self):
        """Fence in-flight admissions and signal active work under the same lock."""
        with self.control:
            self.closing = True
            self.native.flag.set()

    def call(self, operation, request):
        if not isinstance(request, dict) or len(canonical(request)) > REQUEST_LIMIT:
            raise Problem("invalid_request", "request", "check_request")
        if self.shared is not None:
            read = operation in {
                "status",
                "search-sessions",
                "query",
                "open",
                "unassigned",
                "quality",
                "topology",
                "graph-query",
                "evidence",
                "open-job",
                "job-status",
                "annotations",
                "endpoints",
                "verify-job",
                "case-verify",
                "replay",
            }
            self.shared.authorize("reader" if read else "editor")
        ticket = digest(request) if operation == "run-job" else None
        with self.control:
            if self.closing:
                raise Problem("workspace_closing", "workspace", "reopen_workspace")
            if operation in ("cancel-job", "job-status") and self.replays:
                return self.replays.operate(operation, request)
            if operation == "cancel":
                if self.active:
                    self.native.flag.set()
                return dict(requested=self.active)
            if self.active:
                if ticket is None or self.pending is None or self.pending[0] != ticket:
                    raise Problem("workspace_busy", "operation", "retry")
                waiting = self.pending[1]
            else:
                waiting = None
                self.native.flag.clear()
                self.active = True
                self.pending = (ticket, Future()) if ticket else None
        if waiting is not None:
            return waiting.result()
        try:
            result = self._execute(operation, request)
            if self.pending:
                self.pending[1].set_result(result)
            return result
        except BaseException as error:
            if self.pending:
                self.pending[1].set_exception(error)
            raise
        finally:
            with self.control:
                self.active = False
                self.pending = None

    def _execute(self, operation, request):
        try:
            with self.repo.held():
                return self._run(operation, request)
        except Problem:
            raise
        except StorageDenied as exc:
            raise _denied() from exc
        except OSError as exc:
            if exc.errno in (errno.ENOSPC, errno.EDQUOT):
                raise _denied() from exc
            raise Problem("workspace_io", "workspace", "inspect_workspace") from exc
        except (TypeError, ValueError, KeyError, IndexError, AttributeError) as exc:
            raise Problem("invalid_request", "request", "check_request") from exc

    def _run(self, op, request):
        if op in ("init", "status") and request:
            raise Problem("invalid_request", op, "check_request")
        repo = self.repo
        if repo.path.is_symlink():
            raise Problem("path_outside_root", "workspace", "inspect_workspace")
        # Reject links and nonregular dependencies before reading any workspace file.
        census(self.budget.root)
        # The results which the request names stay while others make room.
        self.named = frozenset(sha.decode() for sha in _DIGEST.findall(canonical(request)))
        manifest = repo.load()
        if op == "init" and not repo.pointer.exists():
            with self.reserve(65536):
                repo.prepare()
                repo.commit(manifest)
        if op in ("init", "status"):
            return dict(
                initialized=repo.pointer.exists(),
                profile=manifest["profile"],
                revision=manifest["revision"],
                inputs=[
                    dict(input=key, **repo.dataset(version)["entry"])
                    for key, version in sorted(manifest["inputs"].items())
                ],
                snapshot=manifest["current_snapshot"],
                recovery=recovery.last(repo),
            )
        if op == "import":
            if request.keys() - {"path", "capture_point", "gaps"}:
                raise Problem("invalid_request", "import", "check_request")
            # Shared storage holds a capture as one small object.
            maximum = MAX_SOURCE if self.shared is None else MAX_BYTES
            work = repository.size(repo, self.capture_root, request, maximum)
            # An index takes about as much space as its capture.
            peak = max(IMPORT_PEAK, 3 * work.added + 2 * work.again) + work.moved
            entries = max(2048, IMPORT_ENTRIES * work.files)

            def ingest(peak):
                with self.reserve(peak, entries):
                    repo.prepare()
                    return repository.ingest(
                        repo, repo.load(), self.capture_root, request, self.native, maximum
                    )

            try:
                return ingest(peak)
            except Problem as error:
                if error.code != "workspace_disk_budget":
                    raise
            # A connection of one packet takes 100 times the space of the packet.
            return ingest(peak + min(100 * (work.added + work.again), SESSIONS_PEAK))
        if op == "refresh":
            with self.reserve(2 * MAX_DOC):
                repo.prepare()
                return repo.refresh(
                    manifest, self.native, PROFILE, replay.select_maps(self, request)
                )
        from .investigation import discard, integrity

        if op == "verify-workspace":
            return integrity.operate(self, request)
        if op in discard.OPERATIONS:
            if self.shared is not None:
                # The shared state names every snapshot its readers may still open.
                raise Problem("invalid_operation", "shared_workspace", "use_local_workspace")
            with self.reserve(2 * MAX_DOC, 0, frees=True):
                repo.prepare()
                return discard.operate(self, op, request)
        if op in (
            "baseline-run",
            "baseline-open",
            "baseline-diff",
            "baseline-evict",
            "baseline-review",
        ):
            from .investigation import baseline, semantic_search

            # A run replays connections like a search does, then publishes its report.
            peak, entries = case_operations.PEAK, 2048
            if op == "baseline-run":
                jobs = semantic_search.MAXIMUM["replay_jobs"]
                peak, entries = semantic_search.peak(dict(limits=dict(replay_jobs=jobs)))
                peak += MAX_DOC
            with self.reserve(peak, entries):
                repo.prepare()
                return baseline.operate(self, op, request)
        if op in (
            "import-observations",
            "list-observations",
            "read-observations",
            "resolve-evidence-link",
            "evidence-export",
            "read-evidence-export",
        ):
            from .investigation import interop

            peak = 6 * MAX_BYTES
            if op in ("resolve-evidence-link", "evidence-export"):
                # Results that made room for others are made again, one at a time.
                peak += RESULT_PEAK
            with self.reserve(peak):
                repo.prepare()
                return interop.operate(self, op, request)
        if op in ("question", "question-preview"):
            from .investigation import question

            with self.reserve(MAX_RESULT + RESULT_PEAK):
                repo.prepare()
                return question.operate(self, op, request)
        if op in (
            "correlate-sensors",
            "sensor-correlation",
            "sensor-correlations",
            "delete-sensor-correlation",
        ):
            from .investigation import sensors

            with self.reserve(6 * MAX_BYTES):
                repo.prepare()
                return sensors.operate(self, op, request)
        if op in ("timeline", "timeline-page", "timeline-point", "timeline-case"):
            from .investigation import timeline_service

            peak = case_operations.PEAK if op == "timeline-case" else MAX_RESULT + RESULT_PEAK
            with self.reserve(peak):
                repo.prepare()
                return timeline_service.operate(self, op, request)

        from .investigation import topology

        if op in topology.OPERATIONS:
            with self.reserve(6 * MAX_BYTES):
                repo.prepare()
                return topology.operate(self, op, request)
        if op in ("quality", "quality-diff"):
            with self.reserve(4 * MAX_BYTES):
                repo.prepare()
                return (
                    quality.page(self, request)
                    if op == "quality"
                    else quality.compare(self, request)
                )
        if op == "search-transactions":
            from .investigation import semantic_search

            with self.reserve(*semantic_search.peak(request)):
                repo.prepare()
                return semantic_search.search(self, request)
        if op in replay.OPERATIONS:
            with self.reserve(RESULT_PEAK):
                repo.prepare()
                if self.replays is None:
                    self.replays = replay.Replay(self)
                return self.replays.operate(op, request)
        if op in case_operations.OPERATIONS - {"case-export", "pin"}:
            with self.reserve(case_operations.PEAK):
                return case_operations.operate(self, op, request)
        if op not in (
            "search-sessions",
            "publish-sessions",
            "query",
            "unassigned",
            "open",
            "evidence",
            "replay",
            "case-export",
            "pin",
        ):
            raise Problem("invalid_operation", "request", "check_request")
        if op == "search-sessions":
            from .investigation import session_index, session_query

            plan = session_query.Plan.parse(request)
        snapshot, inputs = repo.open_snapshot(manifest, request["snapshot"])
        current = snapshots.analysis(
            snapshots.executable_hashes(self.native.paths),
            digest(PROFILE),
            snapshot["analysis"]["maps"],
            snapshot["analysis"]["annotation_revision"],
        )
        if current != snapshot["analysis"]:
            raise Problem(
                "snapshot_dependency_missing",
                "analysis",
                "restore_dependency",
                missing=[
                    k
                    for k, v in current["executables"].items()
                    if snapshot["analysis"]["executables"].get(k) != v
                ],
            )
        if op == "publish-sessions":
            from .investigation import session_index

            if set(request) != {"snapshot"}:
                raise Problem("invalid_request", op, "check_request")
            with self.reserve(64 * MIB):
                return session_index.publish(self, inputs, request["snapshot"])
        if op == "search-sessions":
            return session_index.search(self, inputs, plan)
        if op in ("case-export", "pin"):
            with self.reserve(case_operations.PEAK):
                return case_operations.operate(self, op, request, (snapshot, inputs))
        if op in ("query", "unassigned"):
            return views.query(self.native, snapshot, inputs, request, op == "unassigned")
        with self.reserve(EXPORT_PEAK):
            return drilldown.resolve(
                self.native, snapshot, inputs, op, request, repo.path, replay.model(repo, snapshot)
            )


def _request(text):
    """One command line argument holds about 128 KiB, less than a saved answer needs."""
    if text == "-":
        return sys.stdin.buffer.read(REQUEST_LIMIT + 1)
    if text.startswith("@"):
        with open(text[1:], "rb") as stream:
            return stream.read(REQUEST_LIMIT + 1)
    return text.encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("workspace", "capture-root", "bin-dir"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--disk-bytes", type=int, default=DISK_BUDGET)
    parser.add_argument("operation")
    parser.add_argument(
        "request", nargs="?", default="{}", help="JSON, @FILE to read a file, or - for stdin"
    )
    parser.add_argument("--profile", type=Path)
    options = parser.parse_args()
    try:
        request = parse(_request(options.request), REQUEST_LIMIT)
        from .providers import load

        bindings = load(options.profile)
        bindings.pop("event_layout", None)
        workspace = Workspace(
            options.workspace,
            options.capture_root,
            options.bin_dir,
            max_bytes=options.disk_bytes,
            **bindings,
        )
        interruptible()
        private_files()
        with ownership(workspace.budget.root) as owner:
            workspace.recover(owner)
            result = workspace.call(options.operation, request)
        sys.stdout.buffer.write(canonical(result) + b"\n")
        # A scheduled check has to notice damage without reading the report.
        return 0 if result.get("intact", True) else 1
    except Problem as error:
        failure = error
    except WorkspaceBusy as busy:
        failure = Problem("workspace_busy", "workspace", "close_owner", detail=str(busy))
    except StorageDenied as denied:
        failure = Problem("workspace_denied", "workspace", "inspect_workspace", detail=str(denied))
    except (OSError, ValueError):
        failure = Problem("invalid_request", "workspace", "check_request")
    sys.stderr.buffer.write(canonical(failure.as_dict()) + b"\n")
    return 1


if __name__ == "__main__":
    sys.exit(main())
