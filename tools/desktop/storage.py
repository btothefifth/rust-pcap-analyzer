"""One logical admission owner for the trusted, exclusively owned workspace.

Counts retained files (including hardlink names) conservatively, never deletes
retained evidence, and reserves coexistence peaks before writers start. This is
not a filesystem quota: external writers/trusted executables and sampled native
SQLite allocation are outside an exact physical-cap guarantee. The manager's
create-new owner marker prevents restart from reclaiming uncertain live writers.
"""

from __future__ import annotations

import os
import re
import signal
import stat
import threading
from bisect import bisect_right, insort
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

MAX_ENTRIES = 32768
MAX_JOBS = 128
MAX_RESEARCH = 1024
MAX_EXPORTS = 128
MIN_JOB_BUDGET = 512 * 1024
DISK_BUDGET = 10 * 1024**3


OWNER = ".owner.lock"


class StorageDenied(ValueError):
    """Retained bytes/cardinality or unresolved writer ownership deny admission."""


class WorkspaceBusy(FileExistsError):
    """Another process owns the workspace, or one stopped without releasing it."""

    def __init__(self, path):
        self.path = path
        try:
            self.pid = int(path.read_bytes()[:20])
        except (OSError, ValueError):
            self.pid = None
        super().__init__(f"{path} marks the workspace as in use{self._owner()}")

    def _owner(self):
        if self.pid is None or os.name != "posix":
            return "" if self.pid is None else f" by process {self.pid}"
        try:
            os.kill(self.pid, 0)
        except ProcessLookupError:
            return (
                f" by process {self.pid}, which has ended. Check that no worker still"
                " uses the workspace, then delete this file"
            )
        except OSError:
            pass
        return f" by process {self.pid}"


def take(root):
    """Take the workspace for this process. An existing marker is never taken over."""
    path = Path(root) / OWNER
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise WorkspaceBusy(path) from None
    with os.fdopen(fd, "wb") as marker:
        marker.write(str(os.getpid()).encode())
    return path


@contextmanager
def _uninterrupted():
    """Let a request to stop wait until the end of this block."""
    if os.name != "posix":
        yield
        return
    stops = {signal.SIGINT, signal.SIGTERM, signal.SIGHUP}
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, stops)
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)


@contextmanager
def ownership(root):
    path = None
    try:
        with _uninterrupted():
            path = take(root)
        yield
    finally:
        if path is not None:
            path.unlink()


def interruptible():
    """Make a request to stop unwind like Ctrl+C, so that the marker is released."""
    for name in ("SIGTERM", "SIGHUP"):
        number = getattr(signal, name, None)
        # nohup leaves SIGHUP ignored. Keep it so.
        if number is not None and signal.getsignal(number) == signal.SIG_DFL:
            signal.signal(number, signal.default_int_handler)


@dataclass
class Census:
    files: dict
    entries: int

    @property
    def bytes(self):
        return sum(self.files.values())


def census(directory, max_entries=MAX_ENTRIES):
    """Bounded recursive traversal; reject unsafe or unmeasurable retained state."""
    root = Path(directory)
    files = {}
    entries = 0
    pending = [root]
    while pending:
        parent = pending.pop()
        with os.scandir(parent) as iterator:
            for entry in iterator:
                entries += 1
                if entries > max_entries:
                    raise StorageDenied(
                        "workspace entry budget; retain evidence and clean up explicitly"
                    )
                try:
                    info = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue  # Atomic worker state staging may have just moved.
                path = Path(entry.path)
                if stat.S_ISLNK(info.st_mode):
                    raise StorageDenied("workspace symlink rejected")
                if stat.S_ISDIR(info.st_mode):
                    pending.append(path)
                elif stat.S_ISREG(info.st_mode):
                    files[path] = info.st_size
                else:
                    raise StorageDenied("workspace special file rejected")
    return Census(files, entries)


@dataclass(eq=False)
class Reservation:
    owner: object
    path: Path
    peak: int
    entries: int
    basis: int = 0
    active: bool = True

    def release(self):
        with self.owner.lock:
            if self.active:
                self.owner.reservations.remove(self)
                self.active = False


class WorkspaceBudget:
    def __init__(self, root, limit, *, max_entries=MAX_ENTRIES):
        if type(limit) is not int or not 65536 <= limit < 50_000_000_000:
            raise ValueError("workspace disk budget outside 64 KiB..<50 GB")
        self.root = Path(root)
        self.limit = limit
        self.max_entries = max_entries
        self.lock = threading.RLock()
        self.reservations = []
        self.research = {}
        initial = census(self.root, max_entries)
        # Legacy over-budget evidence stays readable. New writes are denied.
        for path in initial.files:
            if (
                path.name == "receipt.json"
                and path.parent.parent.name == "research"
                and path.parent.parent.parent.parent == self.root / "runs"
                and re.fullmatch(r"[0-9a-f]{32}", path.parent.name)
            ):
                keys = self.research.setdefault(path.parent.parent.parent.name, [])
                keys.append(path.parent.name)
        for keys in self.research.values():
            keys.sort()

    def _usage(self):
        current = census(self.root, self.max_entries)
        charged = current.bytes
        entries = current.entries
        for claim in self.reservations:
            inside = sum(
                size
                for path, size in current.files.items()
                if path == claim.path or claim.path in path.parents
            )
            charged += max(0, claim.basis + claim.peak - inside)
            # Conservative: entry reservations remain charged while active.
            entries += claim.entries
        return current, charged, entries

    def available(self):
        with self.lock:
            _, charged, _ = self._usage()
            return max(0, self.limit - charged)

    def short(self, peak, entries):
        """How many bytes and entries a reservation lacks. Neither is above zero if it fits."""
        with self.lock:
            _, charged, count = self._usage()
            return charged + peak - self.limit, count + entries - self.max_entries

    def reserve(self, path, peak, *, entries=1, kind=None, maximum=None):
        path = Path(path)
        if (
            type(peak) is not int
            or peak < 0
            or type(entries) is not int
            or entries < 0
            or self.root not in path.parents
        ):
            raise ValueError("invalid workspace reservation")
        with self.lock:
            current, charged, count = self._usage()
            for claim in self.reservations:
                if path == claim.path or path in claim.path.parents or claim.path in path.parents:
                    raise StorageDenied("workspace writer still owns this scope")
            if kind is not None:
                parent = path.parent
                existing = 0
                if parent.exists():
                    with os.scandir(parent) as iterator:
                        for _ in iterator:
                            existing += 1
                            if existing >= maximum:
                                raise StorageDenied(kind + " retention count budget")
                existing += sum(r.path.parent == parent for r in self.reservations)
                if existing >= maximum:
                    raise StorageDenied(kind + " retention count budget")
            if charged + peak > self.limit:
                raise StorageDenied(
                    "workspace retained disk budget; retain evidence and clean up explicitly"
                )
            if count + entries > self.max_entries:
                raise StorageDenied("workspace entry budget")
            basis = sum(
                size for item, size in current.files.items() if item == path or path in item.parents
            )
            claim = Reservation(self, path, peak, entries, basis)
            self.reservations.append(claim)
            return claim

    def register_research(self, job, rid):
        with self.lock:
            keys = self.research.setdefault(job, [])
            if rid not in keys:
                insort(keys, rid)

    def research_keys(self, job, after="", limit=100):
        with self.lock:
            keys = self.research.get(job, [])
            offset = bisect_right(keys, after)
            selected = keys[offset : offset + limit]
            return selected, offset + len(selected) < len(keys)

    def status(self):
        with self.lock:
            current, charged, entries = self._usage()
            return {
                "retained_bytes": str(current.bytes),
                "admitted_peak_bytes": str(charged),
                "disk_budget": str(self.limit),
                "retained_entries": current.entries,
                "entry_budget": self.max_entries,
                "active_reservations": len(self.reservations),
                "accounting": "logical_admission_and_sampled_worker_monitor",
                "cleanup": (
                    "explicit_owner_cleanup_required; evidence_is_never_automatically_deleted"
                ),
            }
