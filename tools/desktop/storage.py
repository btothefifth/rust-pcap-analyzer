"""One logical admission owner for the trusted, exclusively owned workspace.

Counts retained files (including hardlink names) conservatively, never deletes
retained evidence, and reserves coexistence peaks before writers start. This is
not a filesystem quota: external writers/trusted executables and sampled native
SQLite allocation are outside an exact physical-cap guarantee.

One process owns the workspace through a marker file. On POSIX it also locks the
file, and the programs it starts inherit that lock. The system releases the lock
when the last of them ends, however it ends. Only then may another process take the
marker over. That is also so for a marker without content, which a power failure can leave.
Without such locks an existing marker is never taken over.
"""

from __future__ import annotations

import errno
import os
import re
import signal
import stat
import threading
import time
from bisect import bisect_right, insort
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path

try:
    import fcntl
except ImportError:
    fcntl = None

# A followed recording takes about 25 for each of its files.
MAX_ENTRIES = 1 << 18
# A mistyped limit, rather than a workspace that anyone has.
_MAX_BUDGET = 1 << 44
MAX_JOBS = 128
MAX_RESEARCH = 1024
MAX_EXPORTS = 128
MIN_JOB_BUDGET = 512 * 1024
DISK_BUDGET = 10 * 1024**3


OWNER = ".owner.lock"
# In the place of a process whose marker does not name it any more.
UNKNOWN = 0
# Seconds that a process may take from making its marker to writing it.
WRITING = 0.05
# Seconds that the helpers of a process that was killed may take until they have ended too.
ENDING = 5.0
_STOPS = {
    getattr(signal, name) for name in ("SIGINT", "SIGTERM", "SIGHUP") if hasattr(signal, name)
}


class StorageDenied(ValueError):
    """Retained bytes/cardinality or unresolved writer ownership deny admission."""


class TooManyEntries(StorageDenied):
    """The number of files and directories is the limit. More disk space does not help."""


class Unsafe(StorageDenied):
    """Something in the workspace that no program should follow or could measure."""

    def __init__(self, path, root, kind):
        super().__init__(f"{kind} in the workspace: {Path(path).relative_to(root)}")


class WorkspaceBusy(FileExistsError):
    """Another process owns the workspace, or one stopped without releasing it."""

    def __init__(self, path):
        self.path = path
        try:
            self.pid, self.locked = _marker(path.read_bytes())
        except OSError:
            self.pid, self.locked = None, False
        super().__init__(f"{path} marks the workspace as in use{self._owner()}")

    @property
    def ended(self):
        """Whether the owner is known to have ended."""
        if not self.pid or os.name != "posix":
            return False
        try:
            os.kill(self.pid, 0)
        except ProcessLookupError:
            return True
        except OSError:
            pass
        # Its parent has not asked for the result yet. Only Linux says so here.
        with suppress(OSError):
            line = Path(f"/proc/{self.pid}/stat").read_bytes()
            return line.rpartition(b")")[2].split()[:1] == [b"Z"]
        return False

    def _owner(self):
        if not self.pid:
            return ""
        if not self.ended:
            return f" by process {self.pid}"
        if self.locked:
            return (
                f" by process {self.pid}, which has ended. A program that it started"
                " still runs. Retry when that has ended"
            )
        return (
            f" by process {self.pid}, which has ended. Check that no worker still"
            " uses the workspace, then delete this file"
        )


def _marker(raw):
    """The process that wrote a marker, and whether it locked the file. A power failure can keep
    the name of a file and lose what was in it, or leave zeros. Such a marker says nothing against
    a lock that somebody gets."""
    if not raw.strip(b"\0"):
        return UNKNOWN, True
    pid, _, rest = raw[:64].partition(b"\n")
    return (int(pid), rest.startswith(b"locked\n")) if pid.isdigit() else (None, False)


# What a filesystem without locks answers, for example some network mounts.
_NO_LOCKS = {errno.ENOLCK, errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS}


class Owner:
    """Exclusive use of a workspace.

    `ended` is the process it was taken over from. It stays set until somebody has tidied up
    after that process."""

    held = {}  # The locks of this process, which its children must inherit.

    def __init__(self, path, fd, ended=None):
        self.path = path
        self.fd = fd
        self.ended = ended
        if fd is not None:
            self.held[fd] = path

    def release(self):
        if self.fd is None:
            self.path.unlink(missing_ok=True)
        elif self.held.pop(self.fd, None):
            if self.ended is not None:
                # Leave the marker as it was found, so that the next owner tidies up.
                _write(self.fd, self.ended)
            elif _current(self.path, self.fd):
                # Without the file nobody can open this lock again. Another process may
                # already have it open, and then finds that the file is gone.
                self.path.unlink()
            os.close(self.fd)


def inherited(*files):
    """What a child process gets, so that it keeps the workspace if this process is killed. It
    also gets the open `files` that are among its arguments."""
    return dict(pass_fds=(*Owner.held, *(fd for file in files for fd in file.fds)))


def _write(fd, pid, locked=True):
    marker = f"{pid}\n{'locked' if locked else ''}\n".encode()
    os.pwrite(fd, marker, 0)
    os.ftruncate(fd, len(marker))
    os.fsync(fd)


def _current(path, fd):
    try:
        return os.path.samestat(os.fstat(fd), path.lstat())
    except FileNotFoundError:
        return False


def _asked_to_stop():
    """Whether a request to stop waits for the end of `_uninterrupted`."""
    if os.name != "posix":
        return False
    pending = signal.sigpending() & _STOPS
    return any(signal.getsignal(number) != signal.SIG_IGN for number in pending)


def _lock(path, fd, new):
    """Lock a marker, or raise `WorkspaceBusy` if another process has it. If its owner has ended,
    what it started ends soon too, so wait for that, but not against a request to stop."""
    limit = time.monotonic() + ENDING
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            # Whoever only looks at a new marker lets go of it at once. One who takes it, because
            # it is empty, writes there.
            if _asked_to_stop():
                raise WorkspaceBusy(path) from None
            if not new or os.fstat(fd).st_size:
                busy = WorkspaceBusy(path)
                if not busy.locked or not busy.ended or time.monotonic() > limit:
                    raise busy from None
                time.sleep(0.01)
            else:
                time.sleep(0.001)


def _found(fd):
    """Whom a marker names that nobody locks now. An earlier version did not lock its marker,
    and it is empty until that version has written it."""
    marker = _marker(os.pread(fd, 64, 0))
    if marker[0] == UNKNOWN:
        time.sleep(WRITING)
        marker = _marker(os.pread(fd, 64, 0))
    return marker


def take(root):
    """Take the workspace for this process, also from a locked owner that has ended."""
    path = Path(root) / OWNER
    if fcntl is None:
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            raise WorkspaceBusy(path) from None
        with os.fdopen(fd, "wb") as marker:
            marker.write(f"{os.getpid()}\n\n".encode())
        return Owner(path, None)
    while True:
        try:
            fd, new = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600), True
        except FileExistsError:
            try:
                fd, new = os.open(path, os.O_RDWR | os.O_NOFOLLOW), False
            except FileNotFoundError:
                continue  # It was released just now.
            except OSError:
                raise WorkspaceBusy(path) from None
        try:
            try:
                _lock(path, fd, new)
            except WorkspaceBusy:
                new = False  # It belongs to the other one now.
                raise
            except OSError as error:
                if error.errno not in _NO_LOCKS:
                    raise
                if not new:
                    raise WorkspaceBusy(path) from None
                _write(fd, os.getpid(), locked=False)
                os.close(fd)
                return Owner(path, None)
            if not _current(path, fd):
                os.close(fd)
                continue
            # One who took a new marker first can have ended since.
            untouched = new and not os.fstat(fd).st_size
            ended, locked = (None, True) if untouched else _found(fd)
            if not untouched and (ended is None or not locked):
                # An earlier version did not lock the file, so its owner may still run.
                raise WorkspaceBusy(path)
            _write(fd, os.getpid())
        except BaseException:
            if new:
                path.unlink(missing_ok=True)
            os.close(fd)
            raise
        return Owner(path, fd, ended)


@contextmanager
def _uninterrupted():
    """Let a request to stop wait until the end of this block."""
    if os.name != "posix":
        yield
        return
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, _STOPS)
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)


@contextmanager
def ownership(root):
    owner = None
    try:
        with _uninterrupted():
            owner = take(root)
        yield owner
    finally:
        if owner is not None:
            owner.release()


def interruptible():
    """Make a request to stop unwind like Ctrl+C, so that the marker is released."""
    for name in ("SIGTERM", "SIGHUP"):
        number = getattr(signal, name, None)
        # nohup leaves SIGHUP ignored. Keep it so.
        if number is not None and signal.getsignal(number) == signal.SIG_DFL:
            signal.signal(number, signal.default_int_handler)


def private(root):
    """Create the workspace directory, or close an existing one to other users."""
    root = Path(root)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "posix":
        mode = stat.S_IMODE(root.stat().st_mode)
        if mode & 0o077:
            try:
                root.chmod(mode & ~0o077)
            except PermissionError:
                raise StorageDenied(
                    "other users can open the workspace directory, and another user owns it"
                ) from None


def private_files():
    """Let only this user read what this process and its children write."""
    os.umask(0o077)


@dataclass
class Census:
    """What a directory holds. Most callers want sums, and a path object for each file takes
    longer than looking at it."""

    names: dict
    entries: int
    unsafe: dict = field(default_factory=dict)

    @cached_property
    def files(self):
        return {Path(name): size for name, size in self.names.items()}

    @property
    def bytes(self):
        return sum(self.names.values())

    def inside(self, path):
        """The bytes of one file or directory."""
        start = os.path.join(path, "")
        whole = self.names.get(str(path), 0)
        return whole + sum(n for name, n in self.names.items() if name.startswith(start))


# In these places it is the damage of one input, of one record, or of a file that can be made again
# or was put aside. The readers of these refuse a link, and nothing that is lost there makes
# something else look as if it belonged to nobody.
_APART = (
    (
        *("work", "datasets", "quarantine", "health", "recorders", "results", "replay-jobs"),
        *("replay-work", "session-views", "identities", "snapshots", "maps", "cases", "retention"),
    ),
    ("search.v1", "plans.v1", "last-recovery"),
)
# What a census says of a directory that it may not read.
UNREADABLE_ENTRY = "unreadable directory"


def _apart(path, root):
    """Whether what is wrong at a place of the workspace `root` concerns only a part of it."""
    top, *names = Path(path).relative_to(root).parts
    folders, files = _APART
    if top != "investigation" or not names:
        return False
    return len(names) > 1 and names[0] in folders or names[0].partition("-")[0] in files


def loose(directory):
    """A census that skips what no program should follow, for a directory that will go or whose
    damage is known already."""
    return census(directory, unsafe={})


def survey(root, directory=None, max_entries=MAX_ENTRIES, note=None):
    """A census of a workspace, or of a directory in it, that goes on past what is unsafe in a
    part of it. That part does not count, and is in `unsafe`."""
    unsafe = {}
    found = census(directory or root, max_entries, note, unsafe)
    for path, kind in unsafe.items():
        if not _apart(path, root):
            raise Unsafe(path, root, kind)
    found.unsafe = unsafe
    return found


def census(directory, max_entries=MAX_ENTRIES, note=None, unsafe=None):
    """Bounded recursive traversal; reject unsafe or unmeasurable retained state, or put it into
    `unsafe` with its kind. It tells `note` each file and directory with what the system says
    about it."""

    root = os.fspath(directory)

    def refuse(path, kind):
        if unsafe is None:
            raise Unsafe(path, root, kind)
        unsafe[path] = kind

    files = {}
    entries = 0
    pending = [root]
    while pending:
        parent = pending.pop()
        try:
            found = os.scandir(parent)
        except FileNotFoundError:
            if parent == root:
                raise
            continue  # A running program just removed its scratch directory.
        except PermissionError:
            refuse(parent, UNREADABLE_ENTRY)
            continue
        with found as iterator:
            for entry in iterator:
                entries += 1
                if entries > max_entries:
                    raise TooManyEntries(
                        "workspace entry budget; retain evidence and clean up explicitly"
                    )
                try:
                    info = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue  # Atomic worker state staging may have just moved.
                except PermissionError:
                    # The names in it can be read, but not what they are.
                    refuse(parent, UNREADABLE_ENTRY)
                    break
                if stat.S_ISLNK(info.st_mode):
                    refuse(entry.path, "link")
                    continue
                if stat.S_ISDIR(info.st_mode):
                    pending.append(entry.path)
                elif stat.S_ISREG(info.st_mode):
                    files[entry.path] = info.st_size
                else:
                    refuse(entry.path, "special file")
                    continue
                if note is not None:
                    note(entry.path, info)
    return Census(files, entries)


class Look:
    """What the workspace holds, counted once for several questions on the way to a reservation,
    because counting takes longer with every file. Whoever removes something has it counted again,
    and so does the reservation itself."""

    def __init__(self, budget):
        self.budget = budget
        self._found = None

    @property
    def found(self):
        if self._found is None:
            self._found = self.budget.count()
        return self._found

    def again(self):
        self._found = None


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
        if type(limit) is not int or not 65536 <= limit <= _MAX_BUDGET:
            raise ValueError("workspace disk budget outside 64 KiB..16 TiB")
        self.root = Path(root)
        self.limit = limit
        self.max_entries = max_entries
        self.lock = threading.RLock()
        self.reservations = []
        self.research = {}
        # The most bytes that were there whenever this program looked.
        self.highest = 0
        initial = survey(self.root, max_entries=max_entries)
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

    def count(self):
        current = survey(self.root, max_entries=self.max_entries)
        self.highest = max(self.highest, current.bytes)
        return current

    def _usage(self, look=None):
        current = look.found if look else self.count()
        charged = current.bytes
        entries = current.entries
        for claim in self.reservations:
            charged += max(0, claim.basis + claim.peak - current.inside(claim.path))
            # Conservative: entry reservations remain charged while active.
            entries += claim.entries
        return current, charged, entries

    def available(self):
        with self.lock:
            _, charged, _ = self._usage()
            return max(0, self.limit - charged)

    def short(self, peak, entries, *, alone=False, look=None):
        """How many bytes and entries a reservation lacks. Neither is above zero if it fits.
        `alone` is without what others have reserved and may never use."""
        with self.lock:
            current, charged, count = self._usage(look)
            if alone:
                charged, count = current.bytes, current.entries
            return charged + peak - self.limit, count + entries - self.max_entries

    def reserve(self, path, peak, *, entries=1, kind=None, maximum=None, frees=False):
        """Admit a writer. One that frees space does not have to fit."""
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
            if charged + peak > self.limit and not frees:
                raise StorageDenied(
                    "workspace retained disk budget; retain evidence and clean up explicitly"
                )
            if count + entries > self.max_entries and not frees:
                if current.entries + entries <= self.max_entries:
                    raise StorageDenied(
                        "others have reserved the last files and directories; wait for them"
                    )
                raise TooManyEntries(
                    "the workspace holds too many files and directories;"
                    " remove old inputs and the snapshots that still have them"
                )
            claim = Reservation(self, path, peak, entries, current.inside(path))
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
