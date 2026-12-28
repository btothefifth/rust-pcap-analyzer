"""Local workspace operations shared by the CLI and the desktop HTTP server."""

import argparse
import re
import shutil
import sys
import threading
import time
from concurrent.futures import Future
from contextlib import contextmanager, nullcontext, suppress
from functools import partial
from pathlib import Path

from .investigation import (
    case_operations,
    drilldown,
    follow,
    health,
    helpers,
    job_store,
    parts,
    plan_store,
    quality,
    quality_replay,
    recovery,
    renewal,
    replay,
    repository,
    service_ports,
    session_packets,
    snapshots,
    transaction_store,
    usage,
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
    denied,
    digest,
    parse,
    trouble,
)
from .investigation.ingest import SEARCH_FLAGS
from .investigation.question_provider import QuestionProvider
from .storage import (
    DISK_BUDGET,
    Look,
    StorageDenied,
    TooManyEntries,
    Unsafe,
    WorkspaceBudget,
    WorkspaceBusy,
    interruptible,
    ownership,
    private,
    private_files,
    survey,
)

PROFILE = dict(name="offline", search=SEARCH_FLAGS, export=drilldown.LIMITS)
# At least. A large import takes three times its captures: its copy, the index and sorting.
IMPORT_PEAK = 8 * MAX_BYTES
# One file of a rotation leaves 21 files and directories.
IMPORT_ENTRIES = 32
# What the lines of the most connections add: in the index, its copy and sorting.
SESSIONS_PEAK = 8 * MAX_LINES
EXPORT_PEAK = 4 * MAX_DOC
# What the files of a recorder leave free: room to search and to save a case, at most a quarter of
# the space. A workspace below 1 GiB is too small for that beside the peak of an import.
SPARE = case_operations.PEAK + RESULT_PEAK
SPARE_ENTRIES = 2048
SPARING = 1 << 30
REQUEST_LIMIT = 8 * MIB
# These read published files only, so they can run beside a step that follows a recorder.
BESIDE = ("status", "storage", "search-sessions", "follow-status")
# Helpers go on with what they make for the decoding while one of these runs. These remove or move
# nothing that a helper could be reading. Before anything else the helpers stop.
WITH_HELPERS = frozenset(
    (
        *BESIDE,
        *("follow", "query", "unassigned", "open", "session-parts", "session-packets"),
        *("evidence", "run-job", "open-job", "verify-job", "job-status", "search-transactions"),
        *("timeline", "timeline-page", "timeline-point", "quality", "topology", "graph-query"),
        *("case-list", "case-preview"),
    )
)
# Everything else waits for the step to end: at worst for the import of one large file.
PATIENCE = 120
# How long a person waits behind other people, and how many can wait. The server takes 12 requests
# at once, and one of them may be the cancellation.
TURN, QUEUE = 15, 8
# So often can people stop decoding before it has made anything. Then it finishes something.
FRUITLESS = 3
_DIGEST = re.compile(rb'"([0-9a-f]{64})"')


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
        decoders=1,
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
        self.profile = PROFILE
        self.repo.check = lambda: check_cancel(self.native.flag)
        # One decoder is this process itself.
        self.helpers = helpers.Helpers(root, bin_dir, decoders) if decoders != 1 else None
        # How many results they may make in advance, by the space that an operation has.
        self.ahead = 0
        self.parts = parts.Plans(self.native, self.repo.path)
        self.quality = quality.Passes()
        self.repo.before_publish = lambda: self.native.check_space()
        self.control = threading.Condition()
        self.active = False
        # The operation belongs to a program that follows a recorder and not to a person.
        self.background = False
        # Those programs and people wait here, in the order in which they came.
        self.line = []
        self.people = []
        # Whether the last operation was for a person. Then a program is next.
        self.served = False
        self.withdrawn = 0
        # Whether this one only reads, beside the step of a program.
        self.aside = False
        self.yields = False
        self.interrupted = False
        # How often in a row decoding stopped for somebody before it had made anything, and
        # whether it does not stop now.
        self.fruitless = 0
        self.resolute = False
        self.beside = None
        # How many people read beside the step of a program, and whether nobody may for now.
        self.reading = 0
        self.alone = False
        self.closing = False
        self.replays = None
        self.session_index = None
        self.pending = None
        self.named = frozenset()

    def short(self, peak, entries, look=None):
        """How many bytes and entries are missing for an operation. None if neither is above 0."""
        look = look or Look(self.budget)
        size, entries = self.budget.short(peak, entries, look=look)
        # The investigation may have only a share of the budget, and the disk less than that.
        size = max(size, look.found.inside(self.repo.path) + peak - self.limit)
        return max(size, peak - self._free()), entries

    def _free(self):
        """How much room the disk has."""
        path = self.repo.path
        while not path.exists():
            path = path.parent
        return shutil.disk_usage(path).free

    def _droppable(self, rows):
        """What drops replay results, and the files with the `rows` of searches and with plans."""
        reclaim = partial(
            job_store.Store(self.repo.path).reclaim,
            executables=snapshots.executable_hashes(self.native.paths),
            keep=self.named,
        )
        # It is quicker to divide the long connections again than to decode everything.
        names = [plan_store.NAME, *([transaction_store.NAME] if rows else [])]
        paths = [self.repo.path / name for name in names]
        return reclaim, [(p, p.stat().st_size) for p in paths if p.is_file() and not p.is_symlink()]

    def _crowded(self, entries, rows=True):
        """Whether there are too many files for so many more, whatever the disk space. What
        others only reserved is free again when they have ended."""
        _, entries = self.budget.short(0, entries, alone=True)
        if entries <= 0 or not (self.repo.path / "results").is_dir():
            return entries > 0
        reclaim, stores = self._droppable(rows)
        return not reclaim(0, entries - len(stores), dry=True)

    def _make_room(self, peak, entries, rows=True, spare=(0, 0), look=None):
        """Drop old replay results rather than refuse the operation, and the `rows` of searches
        if even that is not enough. All of it can be made again, so what is left of it counts
        as room to `spare`. Drop nothing if that is not enough, and return whether it is."""
        if not self.repo.path.is_dir():
            return True
        look = look or Look(self.budget)
        size, entries = self.short(peak, entries, look)
        more, further = size + spare[0], entries + spare[1]
        if max(more, further) <= 0:
            return True
        if not (self.repo.path / "results").is_dir():
            return False
        reclaim, stores = self._droppable(rows)
        if any(spare):
            most = sum(size for _, size in stores)
            if not reclaim(more - most, further - len(stores), dry=True):
                return False
            if max(size, entries) <= 0:
                return True
        look.again()
        dropped = []
        while not reclaim(size, entries):
            if not stores:
                return False
            path, freed = stores.pop(0)
            size, entries = size - freed, entries - 1
            dropped.append(path)
        for path in dropped:
            path.unlink()
        return True

    def _with_helpers(self, peak, entries, spare=(0, 0), look=None):
        """Add the space for what helpers still make of the decoding that stopped for this. They
        stop too if there is no room for both, with what is to `spare`."""
        going = self.helpers.unfinished() if self.helpers is not None else 0
        if not going:
            return peak, entries
        look = look or Look(self.budget)
        both = peak + going * RESULT_PEAK, entries + going * 16
        if max(self.short(both[0] + spare[0], both[1] + spare[1], look)) <= 0:
            return both
        self.helpers.forget()
        look.again()
        return peak, entries

    @contextmanager
    def reserve(
        self,
        peak,
        entries=2048,
        *,
        frees=False,
        rows=True,
        spare=(0, 0),
        resumes=False,
        look=None,
    ):
        """Admit a writer. One that frees space is admitted even where there is none left. One
        with bytes and entries to `spare` is admitted only if they stay free, or can be freed.
        One that `resumes` has the space for what the helpers make already."""
        look = look or Look(self.budget)
        if not resumes:
            peak, entries = self._with_helpers(peak, entries, spare, look)
        try:
            if not frees and not self._make_room(peak, entries, rows, spare, look) and any(spare):
                raise StorageDenied("spare")
            if not frees and self._free() < peak:
                raise StorageDenied("disk")
            claim = self.budget.reserve(self.repo.path, peak, entries=entries, frees=frees)
        except Unsafe as error:
            raise trouble(error) from error
        except StorageDenied as error:
            crowded = not frees and self._crowded(entries + spare[1], rows)
            raise denied(TooManyEntries() if crowded else None) from error

        def check_space():
            check_cancel(self.native.flag)
            if self.repo.path.exists():
                now = survey(self.budget.root, self.repo.path)
                self.budget.highest = max(self.budget.highest, now.bytes)
                if now.bytes > claim.basis + peak - 256:
                    raise denied()

        try:
            if claim.basis + peak > self.limit and not frees:
                raise denied()
            self.native.check_space = check_space
            yield
        finally:
            self.native.check_space = lambda: None
            claim.release()

    @contextmanager
    def searching(self, peak, entries, *, rows=True, resumes=False):
        """Admit an operation that may replay. Without the space for several results at a time
        it makes one after the other. One that `resumes` goes on with what helpers make already."""
        ahead, look = 0, Look(self.budget)
        if self.helpers is not None and self.repo.path.is_dir():
            most = self.helpers.ahead
            space = peak + most * RESULT_PEAK, entries + most * 16
            self._make_room(*space, rows=False, look=look)
            # What goes on for the decoding does not count here. If there is no room for it beside
            # all of this, `reserve` stops it.
            short, crowded = self.short(peak, space[1], look)
            ahead = max(0, min(most, -short // RESULT_PEAK)) if crowded <= 0 else 0
            if resumes and self.helpers.unfinished() > ahead:
                self.helpers.forget()
                look.again()
        space = peak + ahead * RESULT_PEAK, entries + ahead * 16
        with self.reserve(*space, rows=rows, resumes=resumes, look=look):
            self.ahead = ahead
            try:
                yield
            finally:
                self.ahead = 0

    @contextmanager
    def removing(self, patience=None):
        """Admit what removes snapshots, once nobody reads beside it any more. Yield whether
        that was so within `patience` seconds. Nobody else begins to read meanwhile."""
        with self.control:
            self.alone = True
        try:
            with self.control:
                alone = self.control.wait_for(lambda: not self.reading, patience)
            if not alone:
                yield False
                return
            if self.helpers is not None:
                self.helpers.forget()
            with self.reserve(2 * MAX_DOC, 0, frees=True):
                self.repo.prepare()
                yield True
        finally:
            with self.control:
                self.alone = False
                self.control.notify_all()

    def recover(self, owner):
        recovery.after(owner, self.repo)

    def admit(self, work, ingest, *, followed=False):
        """Run an import with the space that it takes. The files that a recorder brings never
        take the last of it, or nobody could look at what was recorded."""
        # An index takes about as much space as its capture.
        peak = max(IMPORT_PEAK, 3 * work.added + 2 * work.again) + work.moved
        entries = max(2048, IMPORT_ENTRIES * work.files)
        spare = (0, 0)
        if followed and self.limit >= SPARING:
            spare = min(SPARE, self.limit // 4), SPARE_ENTRIES

        def reserved(peak):
            with self.reserve(peak, entries, spare=spare):
                self.repo.prepare()
                return ingest()

        try:
            return reserved(peak)
        except Problem as error:
            # More bytes do not help if there are too many files.
            if error.code != "workspace_disk_budget" or error.details:
                raise
        # A connection of one packet takes 100 times the space of the packet.
        return reserved(peak + min(100 * (work.added + work.again), SESSIONS_PEAK))

    def decoding(self, peak, entries):
        """Admit decoding in advance. It never takes the space of the rows that it makes, or of
        the next import, which would drop them all again."""
        return self.searching(peak + IMPORT_PEAK, entries + 2048, rows=False, resumes=True)

    @staticmethod
    def analysis(snapshot, executables):
        """How these programs analyze a snapshot, with the maps and notes that it has."""
        made = snapshot["analysis"]
        return snapshots.analysis(
            executables,
            digest(PROFILE),
            made["maps"],
            made["annotation_revision"],
            made.get("ports"),
        )

    def refresh(self, request=None, *, frees=False):
        """Make a snapshot of the current inputs. `frees` says that others can go after it."""
        with self.reserve(2 * MAX_DOC, frees=frees):
            self.repo.prepare()
            request = dict(request or {})
            # Without a word about them it keeps those of the snapshot before.
            ports = {}
            if "ports" in request:
                named = request.pop("ports")
                ports = dict(ports=service_ports.checked({} if named is None else named))
            maps = replay.select_maps(self, request)
            return self.repo.refresh(self.repo.load(), self.native, PROFILE, maps, **ports)

    def shutdown(self):
        """Fence in-flight admissions and signal active work under the same lock."""
        with self.control:
            self.closing = True
            self.native.flag.set()
            self.control.notify_all()
        if self.beside is not None:
            self.beside.shutdown()

    def close(self):
        """Let go of what the session index holds open, and of the helpers."""
        if self.helpers is not None:
            self.helpers.close()
        for one in (self, self.beside):
            if one is not None and one.session_index is not None:
                one.session_index.close()

    @contextmanager
    def giving_way(self):
        """Let any person who asks stop the work in this block, which goes on at the next step.
        If that kept it from getting anywhere for some time, it first finishes something."""
        with self.control:
            self.resolute = True
            if self.fruitless < FRUITLESS:
                self._give_way()
        try:
            yield
        except Problem as error:
            with self.control:
                if error.code != "import_cancelled" or self.closing or not self.interrupted:
                    raise
        finally:
            with self.control:
                self.yields = self.interrupted = self.resolute = False
                if not self.closing:
                    self.native.flag.clear()

    def give_way(self):
        """Something is finished, so people come first again."""
        with self.control:
            if self.resolute:
                self._give_way()

    def _give_way(self):
        self.resolute = False
        self.yields = True
        if self.people:
            self._interrupt()

    def _interrupt(self):
        self.interrupted = True
        self.native.flag.set()

    def _first(self, place):
        """Whether it is the turn of one who waits. If people and programs both wait, they take
        turns, so that neither can keep the other out."""
        if self.active:
            return False
        people, programs = self.people[:1], self.line[:1]
        first = programs or people if self.served else people or programs
        return first[0] is place

    def _admit(self, operation, ticket):
        """Wait until a person's request can begin, can run beside the step of a program, or can
        share what already runs. The time of such a step does not count as waiting for people."""
        place, before = object(), self.withdrawn

        def ready():
            if self.active and self.background and not self.alone and operation in BESIDE:
                return True
            if self.active and self.pending and self.pending[0] == ticket:
                return True
            return self._first(place)

        self.people.append(place)
        try:
            if ready():
                return
            if len(self.people) > QUEUE:
                raise Problem("workspace_busy", "operation", "retry")
            if self.yields:
                self._interrupt()
            left = {True: PATIENCE, False: TURN}
            while not ready():
                step, begin = self.active and self.background, time.monotonic()
                if left[step] <= 0:
                    raise Problem("workspace_busy", "operation", "retry")
                self.control.wait(left[step])
                if self.closing:
                    raise Problem("workspace_closing", "workspace", "reopen_workspace")
                if self.withdrawn != before:
                    raise Problem("import_cancelled", "operation", "retry_import")
                left[step] -= time.monotonic() - begin
        finally:
            self.people.remove(place)
            self.control.notify_all()

    def _line_up(self):
        """Let a program that follows a recorder wait for its turn."""
        place = object()
        self.line.append(place)
        try:
            done = self.control.wait_for(lambda: self.closing or self._first(place), PATIENCE)
            if self.closing:
                raise Problem("workspace_closing", "workspace", "reopen_workspace")
            if not done:
                raise Problem("workspace_busy", "operation", "retry")
        finally:
            self.line.remove(place)
            self.control.notify_all()

    def _beside(self):
        """The same workspace for reading, with a state and a cancellation of its own."""
        if self.beside is None:
            self.beside = Workspace(
                self.budget.root,
                self.capture_root,
                self.native.paths["pcap-index"].parent,
                max_bytes=self.limit,
                budget=self.budget,
                session_provider=self.session_provider,
            )
            self.beside.aside = True
        return self.beside

    def follow(self, request):
        """Do one step for a recorder when nobody else is using the workspace."""
        return self.call("follow", request, background=True)

    def call(self, operation, request, *, background=False):
        if not isinstance(request, dict) or len(canonical(request)) > REQUEST_LIMIT:
            raise Problem("invalid_request", "request", "check_request")
        if self.shared is not None:
            read = operation in {
                "status",
                "storage",
                "search-sessions",
                "query",
                "open",
                "session-parts",
                "session-packets",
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
                "case-list",
                "case-preview",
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
                return dict(requested=self._cancel())
            if background:
                self._line_up()
            else:
                self._admit(operation, ticket)
            beside = waiting = None
            if self.active and self.background:
                beside = self._beside()
                self.reading += 1
            elif self.active:
                waiting = self.pending[1]
            else:
                self.native.flag.clear()
                self.active = True
                self.background = background
                self.served = not background
                self.pending = (ticket, Future()) if ticket else None
                # Who waits counts the time of a step apart.
                self.control.notify_all()
        if beside is not None:
            try:
                return beside.call(operation, request)
            finally:
                with self.control:
                    self.reading -= 1
                    self.control.notify_all()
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
                self.background = False
                self.pending = None
                self.control.notify_all()

    def _cancel(self):
        """Stop what a person asked for, also if it has not begun. Nobody waits for the end of
        a step that follows a recorder."""
        mine = self.active and not self.background
        if mine:
            self.native.flag.set()
        waiting = bool(self.people)
        if waiting:
            self.withdrawn += 1
            self.control.notify_all()
        beside = self.beside is not None and self.beside.call("cancel", {})["requested"]
        return mine or waiting or beside

    def _execute(self, operation, request):
        try:
            if self.helpers is not None and operation not in WITH_HELPERS:
                self.helpers.forget()
            for left in reversed(range(renewal.AGAIN)):
                with self.repo.held():
                    self.repo.news = False
                    try:
                        return self._run(operation, request)
                    except Problem as problem:
                        # Something that is made from the rest can be made again, once nobody
                        # reads beside a recorder.
                        if left and not self.aside and renewal.renewed(self, problem):
                            continue
                        problem = self._explained(problem)
                        # The operation found damage. Now it is known, so do without that input.
                        if not left or not self.repo.news:
                            raise problem from None
        except Problem:
            raise
        except (StorageDenied, OSError) as exc:
            raise trouble(exc) from exc
        except (TypeError, ValueError, KeyError, IndexError, AttributeError) as exc:
            raise Problem("invalid_request", "request", "check_request") from exc

    def _explained(self, problem):
        """If a program says that the files of an input do not fit together, find out which ones,
        and say that instead."""
        concerned, other = health.suspicious(problem)
        if not concerned:
            return problem
        with suppress(Problem, OSError):
            if found := self.repo.suspect(self.named, digest(problem.as_dict()), other):
                return health.refusal(found)
        return problem

    def _run(self, op, request):
        if op in ("init", "status") and request:
            raise Problem("invalid_request", op, "check_request")
        repo = self.repo
        if repo.path.is_symlink():
            raise Problem("path_outside_root", "workspace", "inspect_workspace")
        if op == "storage":
            # Also if something in the workspace is damaged.
            return usage.operate(self, request)
        # Reject links and nonregular files before reading any workspace file. Those in an input
        # are its damage.
        repo.unsafe = survey(self.budget.root).unsafe
        if not self.aside:
            renewal.sweep(repo, self.parts.store)
        # The results which the request names stay while others make room.
        self.named = frozenset(sha.decode() for sha in _DIGEST.findall(canonical(request)))
        manifest = repo.load()
        if manifest["current_snapshot"] and not self.aside:
            renewal.snapshot(self, manifest, manifest["current_snapshot"])
        if op == "init" and not repo.pointer.exists():
            with self.reserve(65536):
                repo.prepare()
                repo.commit(manifest)
        if op in ("init", "status"):
            try:
                ports, left_out = repo.ports(manifest), repo.left_out(manifest)
            except (Problem, OSError):
                # The snapshot is damaged. Whoever opens it is told so.
                ports, left_out = None, manifest.get("settings_left_out", [])
            rows = repo.health(manifest)
            known = {row["input"] for row in rows if row["state"] != health.INTACT}
            earlier = {
                row["input"]: row
                for row in repo.damaged(manifest).values()
                if row["input"] not in known
            }
            return dict(
                initialized=repo.pointer.exists(),
                profile=manifest["profile"],
                revision=manifest["revision"],
                inputs=[
                    dict.fromkeys(snapshots.ENTRY)
                    | (repo.cited(manifest, row["input"], version) or {})
                    | row
                    for (_, version), row in zip(
                        sorted(manifest["inputs"].items()), rows, strict=True
                    )
                ],
                # What only earlier snapshots have. Nothing can be removed because of it.
                damaged_earlier=[earlier[key] for key in sorted(earlier)],
                made_again=renewal.report(repo),
                snapshot=manifest["current_snapshot"],
                # An import comes into the next one.
                snapshot_inputs=sorted(manifest["snapshots"].get(manifest["current_snapshot"], ())),
                ports=ports,
                settings_left_out=left_out,
                recovery=recovery.last(repo),
            )
        if op == "import":
            if request.keys() - {"path", "capture_point", "gaps"}:
                raise Problem("invalid_request", "import", "check_request")
            # Shared storage holds a capture as one small object.
            maximum = MAX_SOURCE if self.shared is None else MAX_BYTES
            return self.admit(
                repository.size(repo, self.capture_root, request, maximum),
                lambda: repository.ingest(
                    repo, repo.load(), self.capture_root, request, self.native, maximum
                ),
            )
        if op == "refresh":
            return self.refresh(request)
        if op in follow.OPERATIONS:
            if self.shared is not None:
                raise Problem("invalid_operation", "shared_workspace", "use_local_workspace")
            return follow.operate(self, op, request)
        from .investigation import discard, integrity, repair

        if op == "verify-workspace":
            return integrity.operate(self, request)
        if op in repair.OPERATIONS:
            if self.shared is not None:
                raise Problem("invalid_operation", "shared_workspace", "use_local_workspace")
            return repair.operate(self, op, request)
        if op in discard.OPERATIONS:
            if self.shared is not None:
                # The shared state names every snapshot its readers may still open.
                raise Problem("invalid_operation", "shared_workspace", "use_local_workspace")
            with self.removing():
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
            peak = case_operations.PEAK
            if op == "baseline-run":
                jobs = semantic_search.MAXIMUM["replay_jobs"]
                search, entries = semantic_search.peak(dict(limits=dict(replay_jobs=jobs)))
                peak = max(search, peak) + MAX_DOC
            with self.searching(peak, entries) if op == "baseline-run" else self.reserve(peak):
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
            with self.searching(peak, 2048):
                repo.prepare()
                return timeline_service.operate(self, op, request)

        from .investigation import topology

        if op in topology.OPERATIONS:
            with self.reserve(6 * MAX_BYTES):
                repo.prepare()
                return topology.operate(self, op, request)
        if op in ("quality", "quality-diff"):
            # Only a view with the boundaries of the stream runs it.
            stream = quality_replay.STREAM_PEAK if "active_flows" in request else 0
            with self.reserve(4 * MAX_BYTES + stream):
                repo.prepare()
                return (
                    quality.page(self, request)
                    if op == "quality"
                    else quality.compare(self, request)
                )
        if op == "search-transactions":
            from .investigation import semantic_search

            with self.searching(*semantic_search.peak(request)):
                repo.prepare()
                return semantic_search.search(self, request)
        if op in replay.OPERATIONS:
            with self.reserve(RESULT_PEAK):
                repo.prepare()
                if self.replays is None:
                    self.replays = replay.Replay(self)
                return self.replays.operate(op, request)
        if op == "case-list":
            return case_operations.operate(self, op, request)
        if op in case_operations.OPERATIONS - {"case-export", "case-preview", "pin"}:
            with self.reserve(case_operations.PEAK):
                return case_operations.operate(self, op, request)
        if op not in (
            "search-sessions",
            "publish-sessions",
            "query",
            "unassigned",
            "open",
            "session-parts",
            "session-packets",
            "evidence",
            "replay",
            "case-export",
            "case-preview",
            "pin",
        ):
            raise Problem("invalid_operation", "request", "check_request")
        if op == "search-sessions":
            from .investigation import session_index, session_query

            plan = session_query.Plan.parse(request)
        snapshot, inputs = repo.open_snapshot(manifest, request["snapshot"], partial=True)
        current = self.analysis(snapshot, snapshots.executable_hashes(self.native.paths))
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
            from .investigation import session_files, session_index

            if set(request) != {"snapshot"}:
                raise Problem("invalid_request", op, "check_request")
            if inputs.damaged:
                raise health.refusal(inputs.missed())
            with self.reserve(session_files.MAX_FILE + 32 * MIB):
                found = session_index.publish(self, inputs, request["snapshot"])
                return health.told(found, inputs)
        if op == "search-sessions":
            return session_index.search(self, inputs, plan)
        if op in ("case-export", "case-preview", "pin"):

            def reserved(peak, **options):
                with self.reserve(peak, **options):
                    return case_operations.operate(self, op, request, (snapshot, inputs))

            if case_operations.searched(request):
                try:
                    return reserved(case_operations.PEAK + RESULT_PEAK, rows=False)
                except Problem as error:
                    if error.code != "workspace_disk_budget":
                        raise
            # A small workspace has no room for the largest result, and most are far smaller.
            return reserved(case_operations.PEAK)
        if op in ("query", "unassigned"):
            unassigned = op == "unassigned"
            found = views.query(self.native, snapshot, inputs, request, unassigned)
            lacking = {key: inputs[key] for key in found["pending"]}
            if lacking and renewal.documents(self, lacking):
                found = views.query(self.native, snapshot, inputs, request, unassigned)
            return found
        if op == "session-packets":
            found = session_packets.listing(self, snapshot, inputs, request)
        else:
            with self.reserve(EXPORT_PEAK):
                if op == "session-parts":
                    found = parts.listing(self, snapshot, inputs, request)
                else:
                    found = drilldown.resolve(
                        self.native,
                        snapshot,
                        inputs,
                        op,
                        request,
                        repo.path,
                        partial(replay.model, repo, snapshot),
                        partial(parts.vouch, self),
                    )
        return health.resting(found, (inputs, request["link"]["input"]))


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
    helpers.option(parser)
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
            decoders=options.decoders,
            **bindings,
        )
        interruptible()
        private_files()
        # It only looks, so it does not need the workspace for itself.
        looks = options.operation == "storage"
        with nullcontext() if looks else ownership(workspace.budget.root) as owner:
            if owner is not None:
                workspace.recover(owner)
            try:
                result = workspace.call(options.operation, request)
            finally:
                workspace.close()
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
