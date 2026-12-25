"""Divide connections that are too long for one replay."""

import hashlib
from collections import OrderedDict
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory

from . import basis, drilldown, job_store, plan_store
from .common import MAX_REPLAY, MIB, Problem, digest

PORT = 502
# The most JSON a replay writes for one packet and for one byte of TCP payload,
# measured on Modbus polls of 1 to 125 registers, also with lost requests or responses.
_PACKET, _REPLAY, _BUNDLE = 1300, 970, 1450
_PACKETS = 16384  # drilldown.INPUT
WHOLE = MAX_REPLAY // _BUNDLE  # payload bytes of the longest session replayed whole
# About a quarter of what one replay may write, so that it stays quick to decode and open.
PAYLOAD = 14000
SIZE = ("--part-packets", "4096", "--part-payload-bytes", str(PAYLOAD))
_PLANS = 4096
_BATCH = 128  # The longest command line of Windows holds about 400.
# What one run may read and write, so that it ends in time and its answer is not too long.
_READ = 4_000_000  # packets
_STATES, _ROWS = 32 * MIB, 32_000
_STOPS = ("import_cancelled", "native_timeout", "workspace_disk_budget")


@dataclass(frozen=True)
class Part:
    first: str
    last: str
    first_ns: int | None
    last_ns: int | None
    untimed: bool
    # What the packets before those of its replay say about it, if that is certain.
    start: str | None
    # What the packets after those of its replay say about its requests, if that is certain.
    later: str | None

    def inputs(self):
        around = dict(start=self.start, later=self.later)
        known = {name: text for name, text in around.items() if text is not None}
        return dict(first=self.first, last=self.last, **known)

    def overlaps(self, window):
        if window is None or self.untimed or self.first_ns is None:
            return True
        return self.first_ns < window[1] and window[0] <= self.last_ns


def fits(row):
    """Whether one replay can hold this whole session."""
    packets, payload = (sum(map(int, row[k].values())) for k in ("packets", "payload_bytes"))
    size = max(_BUNDLE * payload, _REPLAY * payload + _PACKET * packets)
    return packets <= _PACKETS and size <= MAX_REPLAY


def modbus(row):
    """Whether the port or the first bytes of a session suggest Modbus."""
    ends = (row["initiator"]["port"], row["responder"]["port"])
    return PORT in ends or "modbus" in row["application_probe"]["candidates"]


def _time(value):
    return None if value is None else int(value)


def _parts(rows):
    return [
        Part(
            row["first"],
            row["last"],
            _time(row["first_timestamp_ns"]),
            _time(row["last_timestamp_ns"]),
            row["packets_without_timestamp"] != "0",
            row["start"],
            row["later"],
        )
        for row in rows
    ]


def _chain(data):
    """What all versions of one rotation have in common. A single capture has no other."""
    entry = data["entry"]
    return entry["header_sha256"] if data["projection"] is not None else digest(entry)


def _weight(plan):
    """The share of one run that it takes to go on from a plan."""
    return max(plan.state_bytes / _STATES, len(plan.parts) / _ROWS)


def _batches(sessions, weigh):
    batch, total = [], 0
    for session in sessions:
        weight = weigh(session)
        if batch and (len(batch) == _BATCH or total + weight > 1):
            yield batch
            batch, total = [], 0
        batch.append(session)
        total += weight
    if batch:
        yield batch


def _files(data, session, first, through):
    """What a division follows from: the files with packets of the session. The planner only
    looks at others between them."""
    if data["projection"] is None:
        return digest([data["entry"], session])
    receipts = data["projection"]["members"][first - 1 : through]
    receipts = [row["receipt_sha256"] for row in receipts]
    return digest([data["entry"]["header_sha256"], receipts, session])


class Plans:
    """The division of a session never changes, but finding it reads all its packets. For one
    that goes on in a new file, a store in the directory `root` tells where to go on."""

    def __init__(self, native, root=None, *, known=None, writes=True):
        self.native = native
        self.store = root and plan_store.Store(root)
        self.root = root
        self.known = OrderedDict() if known is None else known
        self.writes = writes

    def reader(self):
        """The same for whoever may not write."""
        return Plans(self.native, self.root, known=self.known, writes=False)

    def _program(self):
        path = self.native.paths["pcap-session"]
        try:
            with path.open("rb") as stream:
                return digest([hashlib.file_digest(stream, "sha256").hexdigest(), SIZE])
        except OSError:
            return None  # Calling it says what is wrong.

    def _kept(self, data, sessions, program):
        """The stored plans of these sessions that follow from the first files of this rotation,
        and which of them have nothing after that."""
        if not self.store or not program:
            return {}, set()
        chain, count = _chain(data), len(data["projection"]["members"]) if data["projection"] else 0
        plans, whole = {}, set()
        for session, plan in self.store.get(chain, sessions).items():
            first, last = basis.members(data, session)
            if (
                plan.program != program
                or not first <= plan.through <= count
                or plan.basis != _files(data, session, first, plan.through)
            ):
                continue
            if last <= plan.through or plan.packets == basis.packets(data, session):
                whole.add(session)
            elif plan.state_sha256 is None:
                continue
            plans[session] = plan
        return plans, whole

    def _missing(self, data, sessions):
        """Those of the sessions that the store does not know either."""
        keys = {
            session: _files(data, session, *basis.members(data, session)) for session in sessions
        }
        missing = [session for session in sessions if keys[session] not in self.known]
        program = missing and self._program()
        plans, whole = self._kept(data, missing, program) if missing else ({}, set())
        for session in whole:
            self.known[keys[session]] = _parts(plans.pop(session).parts)
        return keys, [session for session in missing if session not in whole], plans, program

    def known_of(self, data, sessions):
        """The parts of those sessions which are divided already."""
        keys = self._missing(data, sessions)[0]
        return {name: self.known[key] for name, key in keys.items() if key in self.known}

    def plan(self, data, sessions):
        """The parts of each session. Several at once share one check of the packet index."""
        keys, missing, plans, program = self._missing(data, sessions)

        def divide(batch, going):
            for session, rows in self._divide(data, batch, going, program).items():
                self.known[keys[session]] = _parts(rows)

        fresh = [session for session in missing if session not in plans]
        for batch in _batches(list(plans), lambda session: _weight(plans[session])):
            try:
                divide(batch, {session: plans[session] for session in batch})
            except Problem as error:
                if error.code in _STOPS:
                    raise
                # Without what an earlier run left it can still work, or says what is wrong.
                fresh += batch
        packets = partial(basis.packets, data) if data["projection"] else lambda session: 0
        for batch in _batches(fresh, lambda session: packets(session) / _READ):
            divide(batch, {})
        for key in keys.values():
            self.known.move_to_end(key)
        found = [self.known[keys[session]] for session in sessions]
        while len(self.known) > _PLANS:
            self.known.popitem(last=False)
        return found

    def compare(self, data, most):
        """Divide some connections again from their first packet, chosen at random. Yield each one
        and whether the store has the same."""
        program = self._program()
        for session in self.store.some(_chain(data), most) if data["projection"] else ():
            plans, _ = self._kept(data, [session], program)
            if session in plans:
                plan = plans[session]
                first, _ = basis.members(data, session)
                again = self._run(data, [session], {}, first, plan.through)[session]
                names = plan.program, plan.basis
                yield session, plan_store.plan(*names, *again) == plan

    def _divide(self, data, sessions, going, program):
        """The rows of each session. Those that go on read only the files after `through`."""
        if data["projection"] is None:
            reports = drilldown.parts(self.native, data, sessions, *SIZE)
            made = {row["session"]: (0, int(row["packets"]), row["parts"], None) for row in reports}
            firsts = dict.fromkeys(sessions, 0)
        else:
            needs = {session: basis.members(data, session) for session in sessions}
            firsts = {session: first for session, (first, _) in needs.items()}
            first = min(going[s].through + 1 if s in going else firsts[s] for s in sessions)
            last = max(last for _, last in needs.values())
            made = self._run(data, sessions, going, first, last)
        if self.store and self.writes and program:
            plans = {}
            for session, row in made.items():
                files = _files(data, session, firsts[session], row[0])
                plans[session] = plan_store.plan(program, files, *row), row[-1]
            self.store.put(_chain(data), plans)
        return {session: rows for session, (_, _, rows, _) in made.items()}

    def _run(self, data, sessions, going, first, last):
        def run(*options):
            members = first, last
            reports = drilldown.parts(self.native, data, sessions, *SIZE, *options, members=members)
            return {row["session"]: (last, int(row["packets"]), row["parts"]) for row in reports}

        if not self.store or not self.writes and not going:
            return {session: (*row, None) for session, row in run().items()}
        with TemporaryDirectory(dir=self.root) as folder:
            before, after = Path(folder) / "before", Path(folder) / "after"
            before.mkdir()
            after.mkdir()
            for session, plan in going.items():
                state = self.store.state(_chain(data), session, plan)
                if state is None:
                    raise Problem("cache_entry_missing", session, "retry")
                (before / session).write_bytes(state)
            made = run(*(("--resume", before) if going else ()), "--checkpoint", after)
            states = {path.name: path.read_bytes() for path in after.iterdir()}
        return {session: (*row, states.get(session)) for session, row in made.items()}


def vouch(workspace, data, job):
    """A replay believes what a part says about the packets before and after it. It calls a reply
    certain and a request unanswered because of that. So the part of a request has to be one that
    the planner makes. That reads all packets of the session, and once for each job is enough."""
    part = job["inputs"].get("part", {})
    if not part.keys() & {"start", "later"}:
        return
    known = job_store.Store(workspace.repo.path, read_only=True).directory(job["key"])
    if (known / "state.json").is_file():
        return
    (division,) = workspace.parts.plan(data, [job["inputs"]["session"]])
    if part not in [one.inputs() for one in division]:
        raise Problem("snapshot_mismatch", "part", "reopen_under_snapshot")
