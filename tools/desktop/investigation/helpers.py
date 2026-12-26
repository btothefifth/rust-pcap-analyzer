"""Programs that make the next replays of a search, so that it uses several processor cores.

A helper only makes what the search would make itself, in a directory that nobody else looks
at: the rows of a replay, or for a timeline the replay result, checked like any other. The
search takes them in its own order, and it alone publishes them. If a helper fails for whatever
reason, or runs other code than the search, the search does that replay itself and reports what
goes wrong then. So a helper decides nothing, and an answer does not depend on how many there are.

Decoding in advance stops whenever a person asks for something, often several times a second. What
the helpers make for it then goes on beside the person's request, and the next step takes it. If
they had to stop as well, nothing that takes longer than such a pause would ever be finished.
"""

import hashlib
import json
import math
import os
import queue
import shutil
import signal
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

from ..storage import Owner, census, inherited, private_files
from . import (
    job_store,
    opening,
    quality_evidence,
    replay,
    row_index,
    row_outline,
    semantic_search,
    transaction_rows,
)
from .common import HEX, Native, Problem, check_cancel, confine, digest
from .repository import Repository

ROOT = Path(__file__).resolve().parents[3]
# The code as it was when this process began. An update can change the files under it, and
# a helper that starts later would then run the new ones.
_CODE = digest(
    [
        [path.relative_to(ROOT).as_posix(), hashlib.sha256(path.read_bytes()).hexdigest()]
        for folder in ("desktop", "evidence")
        for path in sorted((ROOT / "tools" / folder).rglob("*.py"))
    ]
)
MOST = 16
# A helper that nobody needs for so many seconds ends and gives its memory back.
IDLE = 60.0
# A person's search waits no longer than this for a helper that still works for the decoding.
_LENIENT = 1.0
# How long the last writes of a stopped helper may take.
_STOPPING = 5.0
_PROJECTION = ("rows", "exchanges", "replied", "maps", "gaps", "undecoded", "points", "unread")
_FINDINGS = dict(observed=list, streams=list, opening=(dict, type(None)), modbus=bool, units=list)


def option(parser):
    """Let whoever starts a program choose. More than four helpers can take several GiB of
    memory where the sessions are large."""
    try:
        cores = len(os.sched_getaffinity(0))
    except AttributeError:
        cores = os.cpu_count() or 1
    parser.add_argument(
        "--decoders",
        type=int,
        choices=range(1, MOST + 1),
        metavar="N",
        default=min(4, cores),
        help=f"replays to make at the same time, 1 to {MOST} (default: one for each processor "
        "core, and at most 4)",
    )


def _tell(stream, value):
    """One line of JSON for each message."""
    stream.write(json.dumps(value).encode() + b"\n")
    stream.flush()


class Work:
    """One replay that a helper makes. `answer` stays None if it did not work out."""

    def __init__(self, job, stage, whole, owner=None):
        self.job = job
        # The recorder that it is for, or None if a person asked.
        self.owner = owner
        self.stage = stage
        # Whether the result is wanted, and not only its rows.
        self.whole = whole
        self.done = threading.Event()
        self.answer = None
        self.helper = None
        self.began = None
        self.dropped = False


class _Helper(threading.Thread):
    """Hands the work to one process and waits for its answers."""

    def __init__(self, pool):
        super().__init__(daemon=True)
        self.pool = pool
        self.process = None

    def run(self):
        while True:
            try:
                work = self.pool.works.get(timeout=IDLE)
            except queue.Empty:
                self._end()
                self.pool.expire()
                continue
            if work is None:
                return self._end()
            try:
                if self._begin(work):
                    work.answer = self._ask(work)
            finally:
                with self.pool.lock:
                    work.helper = None
                work.done.set()

    def _begin(self, work):
        with self.pool.lock:
            if work.dropped:
                return False
            try:
                if self.process is None or _ended(self.process):
                    self._end()
                    self.process = self.pool.start()
            except OSError:
                return False
            work.helper = self
            work.began = time.monotonic()
        return True

    def _ask(self, work):
        try:
            _tell(self.process.stdin, [work.job, str(work.stage), work.whole])
            answer = json.loads(self.process.stdout.readline())
        except (OSError, ValueError):
            # It was stopped, here or by the system.
            self._end()
            return None
        return _checked(answer, work.whole)

    def kill(self):
        """Stop the helper together with the program that it runs."""
        if self.process is not None:
            _kill(self.process)

    def _end(self):
        """Without its input a helper ends. If the system stopped it alone, what it ran may
        still be there."""
        process = self.process
        if process is None:
            return
        for stream in (process.stdin, process.stdout):
            try:
                stream.close()
            except OSError:
                pass
        limit = time.monotonic() + _STOPPING
        while not _ended(process) and time.monotonic() < limit:
            time.sleep(0.01)
        _kill(process)
        process.wait()
        self.process = None


def _ended(process):
    """Whether a process has ended. It stays on record until somebody waits for it, and so long
    no other process can get its number."""
    if os.name != "posix":
        return process.poll() is not None
    if process.returncode is not None:
        return True
    options = os.WEXITED | os.WNOHANG | os.WNOWAIT
    return os.waitid(os.P_PID, process.pid, options) is not None


def _kill(process):
    if process.returncode is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGKILL) if os.name == "posix" else process.kill()
    except (ProcessLookupError, PermissionError):
        # Nothing is left of the group. macOS says so with the second one.
        pass


def _checked(answer, whole):
    """What a helper made, or None if it is not what this program would have made."""
    try:
        if answer["code"] != _CODE or not HEX.fullmatch(answer["manifest"]):
            return None
        if whole:
            return answer if isinstance(answer["details"], dict) else None
        projection, findings, outline = answer["rows"]
        right = (
            all(isinstance(projection[name], list) for name in _PROJECTION)
            and (
                findings is None
                or all(isinstance(findings[name], kind) for name, kind in _FINDINGS.items())
            )
            and isinstance(outline, dict)
        )
    except (KeyError, TypeError, ValueError):
        return None
    return answer if right else None


class Helpers:
    """The helpers of one workspace. They start when the first search has work for them."""

    def __init__(self, root, bin_dir, size):
        if type(size) is not int or not 1 <= size <= MOST:
            raise Problem("invalid_request", "decoders", "check_request")
        self.command = [sys.executable, "-m", __name__, str(root), str(bin_dir)]
        self.size = size
        # Enough that none has to wait while the search takes in a result.
        self.ahead = 2 * size
        self.works = queue.SimpleQueue()
        self.lock = threading.Lock()
        self.threads = []
        # What they make for decoding that had to stop. The next step asks for the same. Change it
        # only under the lock.
        self.kept = {}

    def start(self):
        process = subprocess.Popen(
            [*self.command, ",".join(map(str, Owner.held))],
            cwd=ROOT,
            env={**os.environ, "PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1"},
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            # One signal then reaches the helper and what it runs.
            start_new_session=os.name == "posix",
            **inherited(),
        )
        confine(process.pid)
        return process

    def running(self):
        return any(thread.process is not None for thread in self.threads)

    def submit(self, job, stage, whole, owner=None):
        work = Work(job, stage, whole, owner)
        if len(self.threads) < self.size:
            helper = _Helper(self)
            helper.start()
            self.threads.append(helper)
        self.works.put(work)
        return work

    def drop(self, works):
        """Stop the work on these, and leave nothing of them behind."""
        begun = []
        with self.lock:
            for work in works:
                work.dropped = True
                if work.helper is not None:
                    work.helper.kill()
                if work.began is not None:
                    begun.append(work)
        # Nobody begins the others now, and a helper can be busy with something else.
        for work in begun:
            work.done.wait(_STOPPING)
            _remove(work.stage)

    def keep(self, works):
        """Let these go on until somebody asks for them."""
        with self.lock:
            self.kept |= works

    def _take(self, choose):
        """Remove those that `choose` names from what is kept, and return them."""
        with self.lock:
            taken = [key for key, work in self.kept.items() if choose(work)]
            return [self.kept.pop(key) for key in taken]

    def resume(self, job, whole):
        """What already makes, or has made, exactly this. None if nothing does."""
        found = self._take(lambda work: work.job == job and work.whole == whole)
        return found[0] if found else None

    def unfinished(self):
        """How many of the kept ones may still write something."""
        with self.lock:
            return sum(not work.done.is_set() for work in self.kept.values())

    def forget(self, owner=None):
        """Drop what was kept, for one recorder or for all, because nobody will ask for it or
        something else needs the room."""
        self.drop(self._take(lambda work: owner in (None, work.owner)))

    def expire(self):
        """Nobody had work for some time, so nobody will ask for what was made before that."""
        # One whose helper died can have left its folder.
        self.drop(self._take(lambda work: work.done.is_set()))

    def make_way(self):
        """A person waits for helpers now. What has not begun, or takes long, has to go."""
        since = time.monotonic() - _LENIENT
        self.drop(
            self._take(
                lambda work: not work.done.is_set() and (work.began is None or work.began < since)
            )
        )

    def close(self):
        self.forget()
        for _ in self.threads:
            self.works.put(None)
        for thread in self.threads:
            thread.join(_STOPPING)
        self.threads = []


def _remove(directory):
    """What the helper ran may still be ending."""
    end = time.monotonic() + _STOPPING
    while directory.exists():
        shutil.rmtree(directory, ignore_errors=time.monotonic() < end)
        if directory.exists():
            time.sleep(0.01)


class Ahead:
    """Reads the replays of a search in their order, and has helpers make the next ones."""

    def __init__(self, workspace, limit, wanted, budget, whole, goes_on, owner):
        self.helpers = workspace.helpers if limit else None
        self.limit = limit
        self.native = workspace.native
        self.service = workspace.replays
        self.stage = self.service.jobs.store.stage
        self.wanted = wanted
        self.budget = budget
        self.whole = whole
        # Tells at the end whether what is not finished is for the next step. None for a search
        # of a person, which has no next step.
        self.goes_on = goes_on
        self.owner = owner
        self.works = {}
        # What this process makes itself is lost when a person stops it, unlike the work of helpers.
        self.begun = self.helpers is not None and (bool(goes_on) or self.helpers.running())

    def over(self, units):
        """Yield each unit, and whether the search may still look at it. The units are counted
        when they are read, because a search divides no more sessions than it may look at."""
        read, more = [], True
        while more or read:
            while more and (not read or self._hungry(len(read))):
                unit = next(units, None)
                if unit is None:
                    more = False
                    break
                read.append((unit, self.budget.charge("candidates")))
                if read[-1][1]:
                    self._consider(unit)
            if read:
                yield read.pop(0)

    def _hungry(self, read):
        """Whether to look further ahead. Units that are decoded already cost little."""
        if self.helpers is None:
            return False
        # Those for another recorder take of the same space. A person's search has its own.
        others = self.helpers.unfinished() if self.goes_on else 0
        return (
            read < 8 * self.limit
            and len(self.works) + others < min(self.limit, self.budget.left["replay_jobs"])
            and time.monotonic_ns() < self.budget.deadline
        )

    def _consider(self, unit):
        key = unit.job["key"]
        if self.helpers is None or key in self.works:
            return
        if not self.wanted(unit):
            return
        if work := self.helpers.resume(unit.job, self.whole):
            self.works[key] = work
            return
        if not self._hungry(0):
            return
        if not self.begun:
            # The search makes the first one itself, before a helper could have started.
            self.begun = True
            return
        if self.goes_on:
            # The units come in the same order each time, so nobody asks for these any more.
            self.helpers.forget(self.owner)
        else:
            self.helpers.make_way()
        stage = self.stage(key)
        self.works[key] = self.helpers.submit(unit.job, stage, self.whole, self.owner)

    def __contains__(self, unit):
        return unit.job["key"] in self.works

    def _wait(self, work, end=math.inf):
        """Return whether the helper made it, by some time at the latest."""
        looked = time.monotonic()
        end = min(end, looked + work.job["limits"]["timeout_ms"] / 1000)
        pause = 0.0
        while not work.done.wait(0.05):
            check_cancel(self.native.flag)
            if not self.goes_on:
                self.helpers.make_way()
            if time.monotonic() > end:
                return False
            if time.monotonic() > looked + pause:
                started = time.monotonic()
                self.native.check_space()
                looked = time.monotonic()
                pause = min(1.0, 10 * (looked - started))
        return work.answer is not None

    def ready(self, job, end=math.inf):
        """Wait for a helper that makes this result, and return whether it did. The time for a
        try of one's own begins after that."""
        work = self.works.get(job["key"])
        if work is None:
            return False
        made = self._wait(work, end)
        if not made:
            self.forget(job)
        return made

    def forget(self, job):
        """The search has no use for what a helper makes or made of this."""
        if work := self.works.pop(job["key"], None):
            self.helpers.drop([work])

    def finished(self):
        """Give what helpers have made when the search has to stop before it took that."""
        for key, work in list(self.works.items()):
            if work.done.is_set() and work.answer is not None:
                yield work.job, work.answer["manifest"], work.answer["rows"]
                self.helpers.drop([self.works.pop(key)])

    def fetch(self, job, stage):
        """Move the result that a helper made into a directory. None if there is nothing."""
        work = self.works.get(job["key"])
        if not self.whole or work is None or not work.done.is_set() or work.answer is None:
            return None
        del self.works[job["key"]]
        for path in work.stage.iterdir():
            path.rename(stage / path.name)
        work.stage.rmdir()
        return work.answer["details"]

    def rows(self, job, end=math.inf):
        """Replay only for the rows: return the digest of the result and what `row_index` takes
        from it, and leave nothing else. None if that did not work out by some time. The replay
        then has to run as a job, which records what is wrong."""
        work = self.works.get(job["key"])
        if work is None:
            stage = self.stage(job["key"])
            try:
                answer = _make(self.service, job, stage, end=end)
            except Exception:
                check_cancel(self.native.flag)
                self.native.check_space()
                return None
            finally:
                _remove(stage)
        else:
            # If somebody stops this, `close` decides what becomes of it.
            made = self._wait(work, end)
            self.forget(job)
            if not made:
                return None
            answer = work.answer
        return answer["manifest"], answer["rows"]

    def close(self):
        works, self.works = self.works, {}
        if works and self.goes_on and self.goes_on():
            self.helpers.keep(works)
        elif works:
            self.helpers.drop(list(works.values()))


@contextmanager
def ahead(workspace, wanted, budget, *, allowed, whole=False, goes_on=None, owner=None):
    """Read ahead for one search, if it may replay and there is space for more than one result.
    `wanted` tells which of its units it will have to replay, and `whole` whether it needs the
    results themselves. `goes_on` tells at the end whether to keep what is not finished, which is
    then for the recorder `owner`."""
    service = workspace.replays
    limit = workspace.ahead if allowed else 0
    service.ahead = Ahead(workspace, limit, wanted, budget, whole, goes_on, owner)
    try:
        yield service.ahead
    finally:
        service.ahead, last = None, service.ahead
        last.close()


def rows(service, job, result, folder):
    """What a search keeps of a result that is there. It is the same that `row_index` makes
    without one."""
    snapshot, data = service.selection(job)
    projection = transaction_rows.build(result, data)
    outline = row_outline.build(projection)
    row = semantic_search.sessions(data)[job["inputs"]["session"]]
    opened = opening.examine(service, snapshot, folder, result["export"], row)
    try:
        return projection, quality_evidence.findings(result, data, opened), outline
    except Problem as error:
        if error.code != "quality_replay_mismatch":
            raise
        # The view reads the result itself then, and says what is wrong with it.
        return projection, None, outline


def _make(service, job, stage, *, whole=False, end=math.inf):
    """Replay in a directory of its own, without a record of it."""
    stage.mkdir()
    end = min(end, time.monotonic() + job["limits"]["timeout_ms"] / 1000)

    def checkpoint(_=None):
        check_cancel(service.workspace.native.flag)
        if time.monotonic() > end:
            raise Problem("job_time_budget", job["key"], "raise_budget")
        job_store.budget(census(stage, max_entries=64).bytes, job)

    if not whole:
        manifest, taken = row_index.make(service, job, stage, checkpoint)
        return dict(code=_CODE, manifest=manifest, rows=taken)
    details = service.make(job, stage, checkpoint)
    manifest = job_store.finish(stage, job, details)
    checkpoint()
    return dict(code=_CODE, details=details, manifest=digest(manifest))


def _receive(stream, works):
    """Read what the search wants. When it is gone, end at once, with everything started here."""
    try:
        for line in stream:
            works.put(json.loads(line))
    finally:
        if os.name == "posix":
            os.killpg(0, signal.SIGKILL)
        os._exit(0)


def main():
    root, bin_dir, held = sys.argv[1:]
    # What this process starts keeps the workspace too, like the children of its owner.
    Owner.held.update((int(fd), None) for fd in held.split(",") if fd)
    private_files()
    out = os.fdopen(os.dup(1), "wb")
    os.dup2(2, 1)
    works = queue.SimpleQueue()
    threading.Thread(target=_receive, args=(sys.stdin.buffer, works), daemon=True).start()
    workspace = SimpleNamespace(repo=Repository(root), native=Native(bin_dir, threading.Event()))
    service = replay.Replay(workspace, read_only=True)
    while True:
        job, stage, whole = works.get()
        try:
            with service.repo.held():
                answer = _make(service, job, Path(stage), whole=whole)
        except Exception:
            # The search does it again and says what is wrong.
            answer = None
        if not (answer and whole):
            shutil.rmtree(stage, ignore_errors=True)
        _tell(out, answer)


if __name__ == "__main__":
    main()
