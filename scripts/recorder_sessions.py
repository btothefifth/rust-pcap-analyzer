"""Which session of a workspace is which connection of the writer, and whether each member of its
row says what was sent.

`MEMBERS` has every member of a row with what it has to be. A test goes through a real row, so
one that comes new to the program needs an entry, or a reason in `UNCHECKED`."""

import collections
import hashlib
import json
import math
from functools import reduce
from operator import add
from typing import NamedTuple

from scripts.recorder_book import FIN, RST, SYN, Connection, Share

SIDES = "initiator", "responder"


class Site(NamedTuple):
    """What is the same for the whole recording."""

    snapshot: str
    capture_point: str
    scope: dict
    # The epoch and the revision of each input, as the list of the snapshot has them.
    versions: dict = {}


def versions(inputs):
    return {
        name: (data["entry"]["epoch"], str(data["entry"]["revision"]))
        for name, data in inputs.items()
    }


class Held(NamedTuple):
    """A session, and the connection that it is of."""

    row: dict
    connection: Connection
    # The files whose packets it has to have, and what those have together.
    files: tuple
    share: Share
    # How many bytes of payload come before any other ones are missing.
    unbroken: int

    @property
    def sides(self):
        """The number of the side that seems to have opened it, and the other one. If nobody saw
        that, it is the one that is seen first."""
        first = 0 if self.begins else self.share.side
        return first, 1 - first

    @property
    def begins(self):
        """Whether the first packet of the connection is there."""
        return self.connection.transport != "tcp" or bool(self.share.flags[0] & SYN)


def _signs(held):
    """What the packets say of the beginning and the end."""
    if held.connection.transport != "tcp":
        return []
    flags = held.share.flags
    closed = _closed(held)
    found = dict(
        syn_observed=any(each & SYN for each in flags),
        fin_observed=any(each & FIN for each in flags),
        reset_observed=any(each & RST for each in flags),
        closed=closed,
        midstream=not held.begins,
    )
    return [name for name, seen in found.items() if seen]


def _closed(held):
    if held.connection.transport != "tcp":
        return None
    flags = held.share.flags
    return any(each & RST for each in flags) or all(each & FIN for each in flags)


def _speaks(held):
    """The program knows a protocol by its first bytes, so it must have them."""
    known = held.begins and held.unbroken and held.connection.protocol
    return [held.connection.protocol] if known else []


def _end(side, n):
    return lambda held, site: held.connection.ends[held.sides[side]][n]


def _digest(value):
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode()).hexdigest()


# The fault that each member stands for, and what it has to be.
MEMBERS = dict(
    transport=("other_ends", lambda held, site: held.connection.transport),
    initiator_ip=("other_ends", _end(0, 0)),
    initiator_port=("other_ends", _end(0, 1)),
    responder_ip=("other_ends", _end(1, 0)),
    responder_port=("other_ends", _end(1, 1)),
    frame_count=("other_packets", lambda held, site: str(held.share.packets)),
    payload_bytes=("other_bytes", lambda held, site: str(held.share.payload)),
    first_ns=("other_time", lambda held, site: str(held.share.first)),
    last_ns=("other_time", lambda held, site: str(held.share.last)),
    tcp_closed=("other_signs", lambda held, site: _closed(held)),
    tcp_signs=("other_signs", lambda held, site: _signs(held)),
    application_candidates=("other_protocol", lambda held, site: _speaks(held)),
    capture_point=("other_place", lambda held, site: site.capture_point),
    scope=("other_place", lambda held, site: site.scope),
    scope_id=("other_place", lambda held, site: _digest(site.scope)),
    link=(
        "other_name",
        lambda held, site: dict(
            snapshot=site.snapshot, input=held.row["input"], session=held.row["session"]
        ),
    ),
)
UNCHECKED = dict(
    input="A name that the workspace makes. The packets of the session are asked for by it.",
    session="A name that the workspace makes. No two rows may have the same one.",
)
FAULTS = (
    *("missing", "divided", "unexpected", "other_members"),
    *dict.fromkeys(fault for fault, _ in MEMBERS.values()),
)


def _pair(row):
    return row["transport"], frozenset((row[s + "_ip"], row[s + "_port"]) for s in SIDES)


def _runs(connection, lost):
    """The files with packets of a connection that came one after the other. Only a loss divides
    them, and behind one the program can begin a new session. It cannot know whether the connection
    was quiet in a file that nobody has, so that divides as well."""
    runs, before = [], None
    for file in sorted(connection.files.keys() - lost):
        if before is None or any(before < gone < file for gone in lost):
            runs.append([])
        runs[-1].append(file)
        before = file
    return runs


def _unbroken(connection, files, lost):
    """How many bytes the program can read before the first one that is missing. If the connection
    was quiet in a lost file, the numbers of its bytes go on."""
    shares = connection.files
    end = min((n for n in shares if n in lost and shares[n].payload), default=math.inf)
    return sum(shares[n].payload for n in files if n < end)


def _share(connection, files):
    return reduce(add, (connection.files[file] for file in files))


def match(connections, rows, lost=()):
    """Find the connection of each session. Return the sessions that have one, the rows that have
    none, and how many are missing or too many. The same ends can come again later."""
    there, sent = collections.defaultdict(list), collections.defaultdict(list)
    for row in rows:
        there[_pair(row)].append(row)
    for connection in sorted(connections, key=lambda one: one.opened):
        if _runs(connection, lost):
            sent[connection.transport, frozenset(connection.ends)].append(connection)
    held, left, counts = [], [], collections.Counter()
    for pair, each in sent.items():
        found = collections.defaultdict(list)
        for row in sorted(there.pop(pair, ()), key=lambda row: int(row["first_ns"] or 0)):
            begin = int(row["first_ns"] or 0)
            mine = [one for one in each if one.opened <= begin] or each[:1]
            found[mine[-1].number].append(row)
        for connection in each:
            runs, mine = _runs(connection, lost), found[connection.number]
            while mine and runs:
                row, files = mine.pop(0), runs.pop(0)
                end = int(row["last_ns"] or 0)
                # After a loss it went on, or not.
                while runs and connection.files[runs[0][0]].first <= end:
                    files += runs.pop(0)
                share, unbroken = _share(connection, files), _unbroken(connection, files, lost)
                held.append(Held(row, connection, tuple(files), share, unbroken))
            counts["missing"] += len(runs)
            counts["divided"] += len(mine)
            left += mine
    for found in there.values():
        counts["unexpected"] += len(found)
        left += found
    return held, left, counts


def compare(connections, rows, site, lost=()):
    """Hold each session that a search lists against the connection that was sent."""
    held, _, found = match(connections, rows, lost)
    counts = dict(written=0, held=len(rows), right=0) | dict.fromkeys(FAULTS, 0)
    counts["written"] = sum(bool(_runs(connection, lost)) for connection in connections)
    names = collections.Counter((row["input"], row["session"]) for row in rows)
    found["other_name"] += sum(count - 1 for count in names.values())
    for one in held:
        faults = {
            fault
            for name, (fault, wanted) in MEMBERS.items()
            if name in one.row and one.row[name] != wanted(one, site)
        }
        if one.row.keys() != MEMBERS.keys() | UNCHECKED.keys():
            faults.add("other_members")
        found.update(faults)
        counts["right"] += not faults
    return counts | found
