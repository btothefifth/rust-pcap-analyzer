"""Which files of a rotation the replay of a session follows from.

A replay needs the files with packets of the session, a missing file before it and the end of
the connection it continues. Files that are added later do not change it, so its key names
only those it needs. The export finds the same files by itself (see selection/scan.rs), and
`drilldown.export` compares both."""

import threading
from array import array
from bisect import bisect_left, bisect_right
from collections import OrderedDict
from contextlib import contextmanager

from . import snapshots, views
from .common import Problem, need

# How many packets a part looks at on either side of its own (see edges.rs).
LOOK = 128
_CHAINS = 8
_BREAKS = ("ledger_cut", "chain_boundary")


class _Session:
    __slots__ = ("ambiguous", "first", "members", "packets", "predecessor")

    def __init__(self, first, predecessor):
        self.first = first
        self.predecessor = predecessor
        # The files that matter to it, and its packets up to the end of each.
        self.members = array("I")
        self.packets = array("Q")
        self.ambiguous = 0

    def add(self, member, packets):
        self.members.append(member)
        self.packets.append(packets)


def _missing():
    return Problem("invalid_request", "session", "check_request")


class _Chain:
    """The sessions of one rotation. It grows with the rotation, and an earlier version of
    the rotation sees only the files it had."""

    def __init__(self):
        self.members = []
        self.entries = {}
        self.sessions = {}
        self.gap = None  # The first of the missing files directly before the next.
        self.lost = None  # The first of the last missing files, however long ago that was.

    def read(self, data):
        members = [(m["receipt_sha256"], m["status"]) for m in data["projection"]["members"]]
        shared = min(len(members), len(self.members))
        if members[:shared] != self.members[:shared]:
            self.__init__()
        entry = data["entry"]
        if self.entries.get(len(members)) != entry:
            header = dict(
                capture_point=entry["capture_point"],
                epoch=entry["epoch"],
                sha256=entry["header_sha256"],
            )
            need(snapshots.chain_entry(header, data["projection"]) == entry, "entry")
            self.entries[len(members)] = dict(entry)
        for number in range(len(self.members) + 1, len(members) + 1):
            self._member(data, number, members[number - 1][1] == "gap")
            self.members.append(members[number - 1])

    def _member(self, data, number, gap):
        kind = "closure" if gap else "segment"
        rows = list(views._read_rows(data, number, "sessions", f"pcap-evidence.session-{kind}.v1"))
        if gap:
            for row in rows:
                session = self.sessions[row["identity"]]
                session.add(number, session.packets[-1])
            self.gap = self.lost = self.gap or number
            return
        for row in rows:
            identity, count = row["identity"], int(row["frames"]["count"])
            session = self.sessions.get(identity)
            if session is None:
                prior = row["possible_predecessor"]
                first = self.gap or number
                if prior is not None:
                    first = min(first, self.sessions[prior].members[-1])
                elif (row["tcp"] or {}).get("midstream") and self.lost:
                    # It was open before its first packet here, so its request can be there.
                    first = self.lost
                session = self.sessions[identity] = _Session(first, prior)
            ambiguous = int(row["ambiguous_frames"])
            if count or ambiguous != session.ambiguous or row["end"]["reason"] in _BREAKS:
                session.add(number, sum(map(int, row["packets"].values())))
                session.ambiguous = ambiguous
        self.gap = None

    def needs(self, identity, head, part, linked):
        session = self.sessions.get(identity)
        end = bisect_right(session.members, head) if session else 0
        if not end:
            raise _missing()
        first, last = session.first, session.members[end - 1]
        if part is not None:
            before = int(part["first"]) - 1 - LOOK
            after = int(part["last"]) + LOOK
            if before > 0:
                at = bisect_right(session.packets, before, 0, end)
                first = session.members[min(at, end - 1)]
            if after < session.packets[end - 1]:
                last = session.members[bisect_right(session.packets, after, 0, end)]
        while linked and session.predecessor:
            session = self.sessions[session.predecessor]
            first = min(first, session.first)
        return first, last

    def changed(self, head, since):
        for identity, session in self.sessions.items():
            end = bisect_right(session.members, head)
            if end and session.members[end - 1] >= since:
                yield identity


_chains = OrderedDict()
_lock = threading.Lock()


@contextmanager
def _chain(data):
    key = str(data["directory"]), data["entry"]["header_sha256"], data["entry"]["revision"]
    with _lock:
        chain = _chains.pop(key, None) or _Chain()
        try:
            chain.read(data)
        except (KeyError, IndexError) as error:
            raise Problem("invalid_index", "sessions", "restore_dependency") from error
        _chains[key] = chain
        while len(_chains) > _CHAINS:
            _chains.popitem(last=False)
        yield chain


def members(data, session, *, part=None, linked=False):
    """The first and the last file that the replay needs. 0 is a capture of its own."""
    if data["projection"] is None:
        return 0, 0
    with _chain(data) as chain:
        return chain.needs(session, len(data["projection"]["members"]), part, linked)


def packets(data, session):
    """How many packets a session has in this version of its input, or None for a session that
    is not in it. This looks in the pinned index, however many sessions there are."""
    if data["projection"] is None:
        for row in views._read_rows(data, 0, "sessions", "pcap-evidence.session-record.v1"):
            if row["identity"] == session:
                return sum(map(int, row["packets"].values()))
        return None
    with _chain(data) as chain:
        found = chain.sessions.get(session)
        end = bisect_right(found.members, len(data["projection"]["members"])) if found else 0
        return found.packets[end - 1] if end else None


def changed(data, since):
    """The sessions of a rotation whose replay is another one because of a file or of those
    after it. Not all have packets in them: a missing file ends a session, and a packet that
    could belong to it counts too."""
    with _chain(data) as chain:
        return set(chain.changed(len(data["projection"]["members"]), since))


def places(data, session, packets):
    """The file of each of these packets of a session, which are counted from 1."""
    with _chain(data) as chain:
        found = chain.sessions[session]
        return [found.members[bisect_left(found.packets, n)] for n in packets]
