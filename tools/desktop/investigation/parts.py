"""Divide connections that are too long for one replay."""

from collections import OrderedDict
from dataclasses import dataclass

from . import basis, drilldown, job_store
from .common import MAX_REPLAY, Problem, digest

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
_BATCH = 256  # The longest command line of Windows holds about 400.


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


def _parts(report):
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
        for row in report["parts"]
    ]


def _key(data, session):
    """The division follows from the files with packets of the session."""
    if data["projection"] is None:
        return digest([data["entry"], session])
    first, last = basis.members(data, session)
    receipts = [row["receipt_sha256"] for row in data["projection"]["members"][first - 1 : last]]
    return digest([data["entry"]["header_sha256"], receipts, session])


class Plans:
    """The division of a session never changes, but finding it reads all its packets."""

    def __init__(self, native):
        self.native = native
        self.known = OrderedDict()

    def known_of(self, data, sessions):
        """The parts of those sessions which are divided already."""
        found = ((session, self.known.get(_key(data, session))) for session in sessions)
        return {session: division for session, division in found if division is not None}

    def plan(self, data, sessions):
        """The parts of each session. Several at once share one check of the packet index."""
        keys = {session: _key(data, session) for session in sessions}
        missing = [session for session, key in keys.items() if key not in self.known]
        for i in range(0, len(missing), _BATCH):
            batch = missing[i : i + _BATCH]
            for report in drilldown.parts(self.native, data, batch, *SIZE):
                self.known[keys[report["session"]]] = _parts(report)
        for key in keys.values():
            self.known.move_to_end(key)
        found = [self.known[keys[session]] for session in sessions]
        while len(self.known) > _PLANS:
            self.known.popitem(last=False)
        return found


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
