"""Divide connections that are too long for one replay."""

import hashlib
from collections import OrderedDict
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory

from . import basis, drilldown, job_store, plan_store, service_ports, session_rows
from .common import MAX_REPLAY, MIB, Problem, digest

# The most JSON a replay writes for one packet and for one byte of TCP payload,
# measured on Modbus polls of 1 to 125 registers, also with lost requests or responses.
_PACKET, _REPLAY, _BUNDLE = 1300, 970, 1450
_PACKETS = 16384  # drilldown.INPUT
WHOLE = MAX_REPLAY // _BUNDLE  # payload bytes of the longest session replayed whole
# About a quarter of what one replay may write, so that it stays quick to decode and open.
PAYLOAD = 14000
# A byte of these protocols can have several values. The planner counts them, but the index of
# the connections has only the bytes. So this is how many bytes of Modbus one can be worth.
_DENSE = dict(dnp3=17, iec104=5)
# A connection of more packets than this can lose some and be certain again after that. Only the
# planner knows from where on, and a new part begins there. It has at least so many before it
# (`shows_all` in parts.rs).
AGAIN = 96
SIZE = ("--part-packets", "4096", "--part-payload-bytes", str(PAYLOAD))
_PLANS = 4096
LISTED = 100  # parts in one answer
_BATCH = 128  # The longest command line of Windows holds about 400.
# What one run may read and write, so that it ends in time and its answer is not too long.
_READ = 4_000_000  # packets
_STATES, _ROWS = 32 * MIB, 32_000
# What decides how the sessions are divided.
RULE = digest([1, *SIZE, MAX_REPLAY, _PACKETS, _PACKET, _REPLAY, _BUNDLE, _DENSE, AGAIN])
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
    # The times of its own packets, without those around them that a replay shows as well.
    own_ns: tuple

    def inputs(self):
        around = dict(start=self.start, later=self.later)
        known = {name: text for name, text in around.items() if text is not None}
        return dict(first=self.first, last=self.last, **known)

    def overlaps(self, window):
        if window is None or self.untimed or self.first_ns is None:
            return True
        return self.first_ns < window[1] and window[0] <= self.last_ns


def fits(row):
    """Whether one replay holds this whole session, without asking the planner. If the session can
    have rows, it is divided as soon as it has more in it than a part, or could be certain again
    after a loss. So it does not matter whether it is in one file or in several. In those of a
    rotation it can go on, and then only its last part is decoded again."""
    packets, payload = (sum(map(int, row[k].values())) for k in ("packets", "payload_bytes"))

    def size(payload):
        return max(_BUNDLE * payload, _REPLAY * payload + _PACKET * packets)

    if packets > _PACKETS or size(payload) > MAX_REPLAY:
        return False
    if packets > AGAIN or size(payload) > _BUNDLE * PAYLOAD:
        if suggests(row, service_ports.USUAL):
            return False
    dense = max((n for name, n in _DENSE.items() if suggests(row, (name,))), default=1)
    return size(dense * payload) <= MAX_REPLAY


def is_whole(row, part):
    """Whether a part is the whole session, because it did not have as much in it as it could."""
    return part["first"] == "1" and int(part["last"]) == sum(map(int, row["packets"].values()))


def suggests(row, protocols):
    """Whether the port or the first bytes of a session suggest one of these protocols."""
    ends = (row["initiator"]["port"], row["responder"]["port"])
    likely = row["application_probe"]["candidates"]
    own = service_ports.of(row)
    return any(not set(own[name]).isdisjoint(ends) or name in likely for name in protocols)


def modbus(row):
    return suggests(row, ("modbus",))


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
            tuple(_time(row[f"own_{end}_timestamp_ns"]) for end in ("first", "last")),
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
    ports = service_ports.member(data.get("ports")).values()
    if data["projection"] is None:
        return digest([data["entry"], session, *ports])
    receipts = data["projection"]["members"][first - 1 : through]
    receipts = [row["receipt_sha256"] for row in receipts]
    return digest([data["entry"]["header_sha256"], receipts, session, *ports])


class Plans:
    """The division of a session never changes, but finding it reads all its packets. For one
    that goes on in a new file, a store in the directory `root` tells where to go on."""

    def __init__(self, native, root=None, *, known=None, sure=None, writes=True):
        self.native = native
        self.store = root and plan_store.Store(root, writes=writes)
        self.root = root
        self.known = OrderedDict() if known is None else known
        # Those that this process made from the packets alone, each with the digest of the state
        # after it. What goes on from such a state is another one.
        self.sure = OrderedDict() if sure is None else sure
        self.writes = writes

    def reader(self):
        """The same for whoever may not write."""
        return Plans(self.native, self.root, known=self.known, sure=self.sure, writes=False)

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
            if last <= plan.through:
                whole.add(session)
            elif plan.state_sha256 is None:
                continue
            plans[session] = plan
        return plans, whole

    def _missing(self, data, sessions, sure=False):
        """Those of the sessions that the store does not know either."""
        keys = {
            session: _files(data, session, *basis.members(data, session)) for session in sessions
        }
        missing = [
            session
            for session, key in keys.items()
            if key not in self.known or sure and key not in self.sure
        ]
        program = missing and self._program()
        plans, whole = self._kept(data, missing, program) if missing else ({}, set())
        if sure:
            plans = {name: plan for name, plan in plans.items() if self._sure(plan)}
            whole &= plans.keys()
        for session in whole:
            self.known[keys[session]] = _parts(plans.pop(session).parts)
        return keys, [session for session in missing if session not in whole], plans, program

    def _sure(self, plan):
        """Whether this process made the plan and its state itself. The file can be another one by
        now, but the digest tells."""
        state = self.sure.get(plan.basis)
        return state is not None and state == plan.state_sha256

    def known_of(self, data, sessions):
        """The parts of those sessions which are divided already."""
        keys = self._missing(data, sessions)[0]
        return {name: self.known[key] for name, key in keys.items() if key in self.known}

    def plan(self, data, sessions, *, sure=False):
        """The parts of each session. Several at once share one check of the packet index. With
        `sure` nothing in them comes from a file that anybody could have changed."""
        keys, missing, plans, program = self._missing(data, sessions, sure)

        def divide(batch, going):
            for session, rows in self._divide(data, batch, going, program, keys).items():
                self.known[keys[session]] = _parts(rows)

        def weight(session):
            """What a run that goes on reads and writes, as a share of what it may."""
            plan = plans[session]
            return max(_weight(plan), (packets(session) - plan.packets) / _READ)

        packets = partial(basis.packets, data) if data["projection"] else lambda session: 0
        fresh = [session for session in missing if session not in plans]
        for batch in _batches(list(plans), weight):
            try:
                divide(batch, {session: plans[session] for session in batch})
            except Problem as error:
                if error.code in _STOPS:
                    raise
                # Without what an earlier run left it can still work, or says what is wrong.
                fresh += batch
        for batch in _batches(fresh, lambda session: packets(session) / _READ):
            divide(batch, {})
        for key in keys.values():
            self.known.move_to_end(key)
        found = [self.known[keys[session]] for session in sessions]
        for held in (self.known, self.sure):
            while len(held) > _PLANS:
                held.popitem(last=False)
        return found

    def stored(self, data):
        """The connections of this snapshot that have a plan which fits, in no order."""
        program = self._program()
        for session in self.store.sessions(_chain(data)):
            # Files that came later can have given a connection another name.
            if basis.packets(data, session) and session in self._kept(data, [session], program)[0]:
                yield session

    def same(self, data, session):
        """Whether a connection divides as the store has it, read again from its first packet."""
        plan = self._kept(data, [session], self._program())[0].get(session)
        if plan is None:
            return True  # Another process has replaced it since.
        first = basis.members(data, session)[0] if data["projection"] else 0
        again = self._run(data, [session], {}, first, plan.through)[session]
        made = plan_store.plan(plan.program, plan.basis, *again)
        if None in (made.state_sha256, plan.state_sha256):
            # Whether a state is kept depends on the others in the same run.
            made, plan = (p._replace(state_sha256=None, state_bytes=None) for p in (made, plan))
        return made == plan

    def _divide(self, data, sessions, going, program, keys):
        """The rows of each session. Those that go on read only the files after `through`."""
        if data["projection"] is None:
            made = self._run(data, sessions, {}, 0, 0)
            firsts = dict.fromkeys(sessions, 0)
        else:
            needs = {session: basis.members(data, session) for session in sessions}
            firsts = {session: first for session, (first, _) in needs.items()}
            first = min(going[s].through + 1 if s in going else firsts[s] for s in sessions)
            last = max(last for _, last in needs.values())
            made = self._run(data, sessions, going, first, last)
        plans = {}
        for session, row in made.items():
            files = _files(data, session, firsts[session], row[0])
            plans[session] = plan_store.plan(program, files, *row), row[-1]
            if session not in going or self._sure(going[session]):
                state = plans[session][0].state_sha256
                self.sure |= {keys[session]: state, files: state}
        if self.store and self.writes and program:
            count = len(data["projection"]["members"]) if data["projection"] else 0
            self.store.put(_chain(data), plans, count)
        return {session: rows for session, (_, _, rows, _) in made.items()}

    def _run(self, data, sessions, going, first, last):
        def run(*options):
            members = (first, last) if data["projection"] else None
            reports = drilldown.parts(self.native, data, sessions, *SIZE, *options, members=members)
            return {row["session"]: (last, int(row["packets"]), row["parts"]) for row in reports}

        if not data["projection"] or not self.store or not self.writes and not going:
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


def listing(workspace, snapshot, inputs, request):
    """The parts of a session, for whoever cannot open it whole: from `offset` on, or from the
    first one with a packet of its own at or after the time `from_ns`."""
    link = request["link"]
    name, offset = drilldown.place(request, "session-parts", "offset", "from_ns")
    session, data = drilldown.linked(workspace.native, snapshot, inputs, link)
    row = session_rows.session(data, session)
    if row is None:
        raise Problem("snapshot_mismatch", "session", "reopen_under_snapshot")
    found, reason = [], None
    if row["transport"] != "tcp":
        reason = "not_tcp"
    elif suggests(row, service_ports.USUAL):
        (found,) = workspace.parts.plan(data, [session])
    else:
        # Most often a file transfer. It would have very many parts, with nothing to decode in them.
        reason = "no_protocol_sign"
    if name == "from_ns":
        # Whether one without any time has that, nobody can say.
        ends = ((n, part.own_ns[1]) for n, part in enumerate(found))
        reached = (n for n, last in ends if last is None or last >= offset)
        offset = next(reached, len(found))
    if offset > len(found):
        raise Problem("invalid_request", "offset", "restart_query")
    end = offset + LISTED

    def told(part):
        own = part.inputs()
        first, last = (None if time is None else str(time) for time in part.own_ns)
        return dict(
            link=link if is_whole(row, own) else dict(link, part=own),
            first_timestamp_ns=first,
            last_timestamp_ns=last,
        )

    return dict(
        snapshot=request["snapshot"],
        link=link,
        packets=str(sum(map(int, row["packets"].values()))),
        reason=reason,
        total=len(found),
        offset=offset,
        parts=[told(part) for part in found[offset:end]],
        next_offset=end if end < len(found) else None,
    )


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
    (division,) = workspace.parts.plan(data, [job["inputs"]["session"]], sure=True)
    if part not in [one.inputs() for one in division]:
        raise Problem("snapshot_mismatch", "part", "reopen_under_snapshot")
