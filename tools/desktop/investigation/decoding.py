"""Decode the Modbus of a recorder in advance, so that a search finds the rows.

A round decodes one snapshot. A connection that goes on has another replay in each, so files
that come during a round are for the next one. What a finished round had is on record. The
next one takes what has another replay since then. If the record says nothing about the files
or programs of today, everything is looked at again, and what is there already costs little.

The record is about connections. Whether each part of one is there is looked up every time,
because a search can have made some of them, and one can have failed."""

from collections import deque
from typing import NamedTuple

from . import (
    basis,
    helpers,
    parts,
    renewal,
    replay,
    semantic_search,
    service_ports,
    transaction_rows,
    transaction_store,
    views,
)
from .common import Problem, check_cancel, digest

# The most connections that are named because they could not be decoded.
NAMED = 4096
# What says nothing about the connection that is decoded.
_LATER = (*semantic_search.PASSING, "import_cancelled")
_LIMITS = {name: semantic_search.MAXIMUM[name] for name in ("candidates", "replay_jobs")}


def peak():
    """The bytes and files that `advance` may add."""
    return semantic_search.peak(dict(limits=_LIMITS))


def results(root, ports, analysis):
    """What the results in the workspace were made with and for, and which file has them."""
    made = {name: analysis[name] for name in ("executables", "profile_sha256", "maps")}
    made["division"] = parts.RULE
    made |= service_ports.member(analysis.get("ports"))
    made = digest([made, transaction_rows.identity()])
    return dict(ports=list(ports), programs=made, store=transaction_store.identity(root))


def _missing(data):
    return [row["member"] for row in data["objects"] if row["status"] == "gap"]


def _receipts(data, files, gaps):
    """Which content the first files have, but for those that were missing."""
    rows = data["projection"]["members"][:files]
    return digest([row["receipt_sha256"] for row in rows if row["member"] not in gaps])


class Left(NamedTuple):
    # Each input with the first file since which its connections can have another replay.
    jobs: list
    # How many imported files that concerns.
    files: int


def left(inputs, record):
    """What came since a round had these inputs, as `covered` describes them."""
    jobs, files = [], 0
    unknown = dict(files=0, gaps=[], receipts=None)
    for one in inputs:
        gaps, total = _missing(one.data), len(one.data["objects"])
        before = record.get(one.key, unknown)
        # The input can have been removed, and its files imported again after a change.
        if before["receipts"] != _receipts(one.data, before["files"], set(before["gaps"])):
            before = unknown
        first = before["files"] + 1
        since = first
        if came := set(before["gaps"]) - set(gaps):
            # The connections that the missing file had ended go on now.
            since, first = 1, min(came)
        if first <= total:
            jobs.append(dict(input=one.key, since=since, after=None))
            files += total - first + 1 - sum(n >= first for n in gaps)
    return Left(jobs, files)


def covered(inputs):
    found = {}
    for one in inputs:
        files, gaps = len(one.data["objects"]), _missing(one.data)
        receipts = _receipts(one.data, files, set(gaps))
        found[one.key] = dict(files=files, gaps=gaps, receipts=receipts)
    return found


def _candidates(data, since, ports):
    """The connections with another replay since a file, the oldest first, so that the results
    of the newest stay when there is no space for all."""
    wanted = basis.changed(data, since)
    # As a search reads them, so that both divide the same connections.
    member = service_ports.member(data.get("ports"))
    found = []
    for file in reversed(data["projection"]["members"]):
        if not wanted:
            break
        if file["status"] == "gap":
            continue
        segments = "pcap-evidence.session-segment.v1"
        for session in views._read_rows(data, file["member"], "sessions", segments):
            if session["identity"] not in wanted:
                continue
            # The last one has the figures of the whole connection.
            wanted.remove(session["identity"])
            ends = {session[side]["port"] for side in ("initiator", "responder")}
            if session["transport"] == "tcp" and not ends.isdisjoint(ports):
                row = session | member
                found.append(semantic_search.Candidate(row["identity"], "", False, row))
    return sorted(found, key=lambda c: (int(c.row["last_timestamp_ns"] or 0), c.session))


class Progress(NamedTuple):
    # The connection that was looked at last, and the first packet of its part.
    after: list | None
    # The connections that could not be decoded, with the reason.
    failed: dict
    finished: bool = False
    # Whether the store of results has no room left.
    full: bool = False
    # How many results it made or was given.
    made: int = 0
    problem: Problem | None = None


class _Round:
    """The replays that are left of one input, in an order that is the same every time."""

    def __init__(self, workspace, snapshot, data, job, ports, failed):
        self.workspace, self.snapshot, self.data = workspace, snapshot, data
        self.after = job["after"]
        self.failed = failed
        self.divided = False
        self.queue = deque(_candidates(data, job["since"], ports))
        if self.after and any(c.session == self.after[0] for c in self.queue):
            while self.queue[0].session != self.after[0]:
                self.queue.popleft()
            if self.after[1] is None:
                self.queue.popleft()

    def units(self, tx, budget):
        """Yield what no result is there for. A connection can fail again without a new try."""
        while self.queue:
            candidate = self.queue[0]
            whole = semantic_search.replay_of(self.snapshot, self.data, candidate)
            units = [whole]
            if not parts.fits(candidate.row):
                try:
                    units = self._parts(candidate, budget)
                except Problem as error:
                    if error.code in _LATER:
                        raise
                    yield whole._replace(reason=semantic_search.why(error.code))
                    self.queue.popleft()
                    continue
            tx.settle(self.data, candidate.session, [unit.job["key"] for unit in units])
            if self.after and self.after[0] == candidate.session:
                units = [unit for unit in units if int(unit.part.first) > int(self.after[1])]
            else:
                self.failed.pop(candidate.session, None)
            yield from [unit for unit in units if not (tx.knows(unit.job) and tx.told(unit.job))]
            self.queue.popleft()

    def _parts(self, candidate, budget):
        others = []
        if not self.divided:
            self.divided = True
            others = [c.session for c in self.queue if not parts.fits(c.row)]
        division = semantic_search.divide(
            self.workspace,
            self.data,
            candidate.session,
            others[: _LIMITS["replay_jobs"]],
            budget,
        )
        return [
            semantic_search.replay_of(self.snapshot, self.data, candidate, part)
            for part in division
        ]


def advance(workspace, now, finished, ports, milliseconds, recorder):
    """Decode connections of the first input that is left in a round, for about so long, but at
    least one. The last replay may finish, or a short time would never get to the end of a long
    one. `finished` is the last round that did."""
    repo = workspace.repo
    manifest = repo.load()
    snapshot, inputs = repo.open_snapshot(manifest, now["snapshot"], partial=True)
    job, failed = now["jobs"][0], now["failed"]
    if workspace.replays is None:
        workspace.replays = replay.Replay(workspace)
    service = workspace.replays
    data, failed, after = inputs[job["input"]], dict(failed), job["after"]
    work = _Round(workspace, snapshot, data, job, ports, failed)
    budget = semantic_search.Budget(_LIMITS | dict(time_ms=milliseconds), patient=True)
    store = transaction_store.Store(repo.path, snapshot, semantic_search.OPTIONS)
    done, problem, made, doubtful = False, None, 0, []
    # Another recorder can have inputs that came after this round began, and one that was
    # removed can come back as long as a snapshot has it.
    known = set(manifest["inputs"]).union(*manifest["snapshots"].values())
    with (
        store.batch() as tx,
        helpers.ahead(
            workspace,
            lambda unit: semantic_search.missing(service, tx, unit, budget),
            budget,
            allowed=True,
            # A person's request stops this step, but not the helpers. The end of the program does.
            goes_on=lambda: workspace.interrupted or not workspace.native.flag.is_set(),
            owner=recorder,
        ) as ahead,
    ):
        tx.begin(now["id"], finished, known, now["inputs"])
        try:
            for unit, counted in ahead.over(work.units(tx, budget)):
                check_cancel(workspace.native.flag)
                # What the helpers have begun is not thrown away.
                late = not (budget.within_time() or unit in ahead)
                if after != job["after"] and (late or not counted):
                    break
                status, reason = "unavailable", unit.reason
                if reason is None:
                    status, _, reason = semantic_search.project(
                        service, tx, unit.job, data, budget, True
                    )
                if status == "pending":
                    break
                session = unit.job["inputs"]["session"]
                if reason in semantic_search.DOUBTFUL:
                    doubtful.append([unit.job["key"], reason])
                if status == "unavailable" and (session in failed or len(failed) < NAMED):
                    failed[session] = reason
                after = [session, unit.part and unit.part.first]
                made += 1
                workspace.give_way()
            else:
                done = True
            workspace.native.check_space()
        except Problem as error:
            if error.code not in _LATER:
                raise
            # What is decoded stays, also if it was not its turn yet.
            problem = error
            for ready, source, rows in ahead.finished():
                if not tx.full():
                    semantic_search.keep(tx, ready, data, source, rows)
                    made += 1
    renewal.replaced(repo, store)
    if doubtful:
        repo.doubt({job["input"]}, digest(doubtful))
    full = "projection_bytes" in budget.exhausted
    return Progress(after, failed, done and problem is None, full, made, problem)
