"""What a recorder wrote, and whether a workspace holds exactly that.

One side of each comparison is the list of the writer of synthetic traffic, or what this module
reads from the files of a real recorder itself. It never comes from the programs that are checked.
Totals are not enough: one lost and one doubled record have the right sum. So everything here goes
by the identity of a file, a packet or a poll. The results are counts, without address or name."""

import collections
import hashlib
import json
import math
import os
import queue
import struct
import threading
import time
from array import array
from bisect import bisect_right
from itertools import pairwise
from operator import itemgetter
from typing import NamedTuple

from tools.desktop.investigation import semantic_search
from tools.desktop.investigation.recorder import CHECKSUM

# How often the folder of a real recorder is listed.
GLANCE = 0.5
# A search takes no more polls than this at a time, because it counts so many rows at most.
WINDOW = 8000
_PCAP = {
    bytes.fromhex(magic): endian
    for magic, endian in (
        ("d4c3b2a1", "<"),
        ("4d3cb2a1", "<"),
        ("a1b2c3d4", ">"),
        ("a1b23c4d", ">"),
    )
}
_PCAPNG = bytes.fromhex("0a0d0d0a")
_SECTION, _INTERFACE, _OLD, _SIMPLE, _STATISTICS, _ENHANCED = 0x0A0D0D0A, 1, 2, 3, 5, 6
_NAME, _DROPS = 2, (5, 7)  # By the interface and by the system.


class Survey(NamedTuple):
    bytes: int
    sha256: str
    # None if the file is not a whole capture.
    packets: int | None
    # Packets of which the recorder kept only the beginning.
    cut: int | None
    # What the recorder says it lost since its start: an interface and its two counts, in the
    # order of the file. None if it says nothing.
    dropped: tuple | None


class File(NamedTuple):
    """One file that should be there."""

    survey: Survey | None
    # When it was finished, by the clock that all processes share.
    since: float | None


class _Damaged(ValueError):
    pass


def _exactly(stream, count):
    data = stream.read(count)
    if len(data) != count:
        raise _Damaged
    return data


def _pcap(stream, endian):
    _exactly(stream, 20)
    record = struct.Struct(endian + "8xII")
    packets = cut = 0
    while head := stream.read(16):
        if len(head) < 16:
            raise _Damaged
        kept, size = record.unpack(head)
        _exactly(stream, kept)
        packets += 1
        cut += kept < size
    return packets, cut, None


def _options(body, endian):
    at = 0
    while at + 4 <= len(body):
        code, size = struct.unpack_from(endian + "HH", body, at)
        if not code:
            return
        yield code, body[at + 4 : at + 4 + size]
        at += 4 + (size + 3) // 4 * 4


def _pcapng(stream):
    packets = cut = section = 0
    endian, limits, names, drops = "<", [], [], {}
    stream.seek(0)
    while head := stream.read(8):
        if head[:4] == _PCAPNG:
            order = _exactly(stream, 4)
            endian = "<" if order == bytes.fromhex("4d3c2b1a") else ">"
            section, limits, names = section + 1, [], []
            head += order
        if len(head) < 8:
            raise _Damaged
        kind, size = struct.unpack(endian + "II", head[:8])
        if size < 12 or size % 4:
            raise _Damaged
        body = _exactly(stream, size - len(head) - 4)
        if _exactly(stream, 4) != head[4:8]:
            raise _Damaged
        if kind == _INTERFACE:
            link, limit = struct.unpack_from(endian + "H2xI", body)
            limits.append(limit)
            name = link, dict(_options(body[8:], endian)).get(_NAME)
            # Several can have the same name, and then their order tells them apart.
            names.append((*name, sum(known[:2] == name for known in names)))
        elif kind in (_ENHANCED, _OLD):
            kept, whole = struct.unpack_from(endian + "12xII", body)
            packets += 1
            cut += kept < whole
        elif kind == _SIMPLE:
            (whole,) = struct.unpack_from(endian + "I", body)
            packets += 1
            cut += bool(limits and 0 < limits[0] < whole)
        elif kind == _STATISTICS:
            found = {
                code: int.from_bytes(value, "little" if endian == "<" else "big")
                for code, value in _options(body[12:], endian)
                if code in _DROPS
            }
            (n,) = struct.unpack_from(endian + "I", body)
            if n >= len(names):
                raise _Damaged
            if found:
                # The counts go on through the file, so the last ones have all.
                drops[section, n] = names[n], *(found.get(code) for code in _DROPS)
    return packets, cut, tuple(drops.values()) or None


def survey(path):
    """Read one file without the programs that are checked."""
    with path.open("rb") as stream:
        sha = hashlib.file_digest(stream, "sha256").hexdigest()
        size = stream.tell()
        stream.seek(0)
        magic = stream.read(4)
        try:
            if magic == _PCAPNG:
                found = _pcapng(stream)
            elif magic in _PCAP:
                found = _pcap(stream, _PCAP[magic])
            else:
                found = None, None, None
        except (_Damaged, struct.error):
            found = None, None, None
    return Survey(size, sha, *found)


def finished(folder, recorder):
    """The files that a recorder has finished, by their place, as its description says it."""
    with os.scandir(folder) as entries:
        names = {entry.name for entry in entries if entry.is_file(follow_symlinks=False)}
    found = {}
    for name in sorted(names):
        place = recorder.names.place(name)
        if place is None or (recorder.sealed == CHECKSUM[1:] and name + CHECKSUM not in names):
            continue
        if recorder.first is None or place >= recorder.first:
            found[place] = name
    if recorder.sealed == "next_file" and found:
        del found[max(found)]
    return found


class Inventory(threading.Thread):
    """The files of a real recorder, as this check sees and reads them itself."""

    def __init__(self, root, recorder):
        super().__init__(name="inventory", daemon=True)
        self.folder, self.recorder = root / recorder.folder, recorder
        self.before = time.monotonic()
        self.since, self.seen, self.surveys = {}, {}, {}
        self.names = queue.SimpleQueue()

    def look(self, *, again=False):
        now = time.monotonic()
        if self.since and now < self.before + GLANCE and not again:
            return
        try:
            there = finished(self.folder, self.recorder)
        except OSError:
            return  # The follower says what is wrong with the folder.
        for place, name in there.items():
            if place not in self.since:
                # It was not there at the look before. So this can be too early, by the time
                # between two looks, and never too late.
                self.since[place], self.seen[place] = self.before, now
                self.names.put((place, name))
        self.before = now

    def run(self):
        while item := self.names.get():
            place, name = item
            try:
                self.surveys[place] = survey(self.folder / name)
            except OSError:
                self.surveys[place] = None  # The recorder removed it, or nobody may read it.

    def files(self, end):
        """Those that were seen until the end of the run, and the places of the later ones."""
        self.look(again=True)
        self.names.put(None)
        self.join()
        there = {p: File(self.surveys[p], t) for p, t in self.since.items() if self.seen[p] <= end}
        return there, self.since.keys() - there.keys()

    def gaps(self):
        """How many numbers are missing between the first file and the last one. Names without
        a number do not show that."""
        if not self.recorder.names.numbered:
            return None
        if not self.since:
            return 0
        first = min(self.since) if self.recorder.first is None else self.recorder.first
        return max(self.since) - first + 1 - len(self.since)

    def came(self, begin, end):
        """How many files the recorder finished in this time."""
        return sum(begin < self.since[p] and at <= end for p, at in self.seen.items())


def dropped(files):
    """How many packets the recorder lost at least, or None if no file says anything.

    It counts from its start, so its last word has all, and a smaller number than before means
    that it was started again. A packet can be in both counts of an interface, so the larger one
    is what is known."""
    now, before = {}, 0
    for _, file in sorted(files.items()):
        for name, *counts in (file.survey and file.survey.dropped) or ():
            said = dict(enumerate(counts))
            said = {n: count for n, count in said.items() if count is not None}
            known = now.get(name, {})
            if any(count < known.get(n, 0) for n, count in said.items()):
                before, known = before + max(known.values()), {}
            now[name] = known | said
    return before + sum(max(counts.values()) for counts in now.values()) if now else None


class Held(NamedTuple):
    """One file as the workspace has it."""

    place: object
    survey: Survey
    # The number of each packet that is in a session or on the list of those that are in none.
    frames: array


def _lines(path):
    with path.open("rb") as stream:
        yield from map(json.loads, stream)


def _frames(run):
    """The packets of each session, and those in none. They are the numbers in the file."""
    numbers = array("Q", (run / "session-frames.bin").read_bytes())
    if struct.pack("=H", 1) != struct.pack("<H", 1):
        numbers.byteswap()
    found = array("Q")
    for row in _lines(run / "sessions.ndjson"):
        at, count = (int(row["frames"][name]) for name in ("offset", "count"))
        found += numbers[at : at + count]
    found.extend(int(row["frame"]) for row in _lines(run / "unassigned-frames.ndjson"))
    return found


def _committed(data):
    return [row for row in data["objects"] if row["status"] == "committed"]


def _place(recorder, row):
    return recorder.names.place(row["object"]["key"].rpartition("/")[2])


def held(repo, inputs, recorder):
    """One file after the other, because a long run has too many packets for the memory."""
    for data in inputs.values():
        for row in _committed(data):
            n, folder = row["member"], data["directory"]
            stored = survey(folder / f"sources/{n}.pcap")
            yield Held(_place(recorder, row), stored, _frames(folder / data["runs"][str(n)]))


def compare_files(given, held, lost=(), later=()):
    """Hold each file and each packet that was written against what the workspace has. `lost`
    are the places of the files that never came on purpose."""
    files = dict.fromkeys(("missing", "changed", "duplicated", "unexpected", "unread"), 0)
    packets = dict.fromkeys(("missing", "repeated", "unexpected"), 0)
    files = dict(written=len(given), held=0) | files | dict(lost_on_purpose=len(lost))
    packets = dict(written=0, held=0) | packets
    seen, digests = set(), {found.survey.sha256 for found in given.values() if found.survey}
    for found in given.values():
        packets["written"] += (found.survey and found.survey.packets) or 0
        files["unread"] += found.survey is None or found.survey.packets is None
    for one in held:
        if one.place in later:
            continue
        files["held"] += 1
        expected = given.get(one.place)
        if one.place in seen:
            files["duplicated"] += 1
        elif expected is None:
            twin = one.survey.sha256 in digests
            files["duplicated" if twin else "unexpected"] += 1
        elif expected.survey and expected.survey[:2] != one.survey[:2]:
            files["changed"] += 1
        first, count = one.place not in seen, one.survey.packets or 0
        seen.add(one.place)
        if expected and expected.survey and expected.survey.packets is not None:
            count = expected.survey.packets
        numbers = set(one.frames)
        beyond = sum(not 1 <= n <= count for n in numbers)
        packets["held"] += len(one.frames)
        packets["repeated"] += len(one.frames) - len(numbers)
        if expected and first:
            packets["unexpected"] += beyond
            packets["missing"] += count - (len(numbers) - beyond)
        else:
            packets["unexpected"] += len(numbers)
    for place in given.keys() - seen:
        files["missing"] += 1
        packets["missing"] += (given[place].survey and given[place].survey.packets) or 0
    return files, packets


def arrivals(repo, manifest, recorder, seen):
    """When a report first named a snapshot with each file. `seen` has the time of each snapshot.
    A higher number says nothing about a file before it, which can have come later."""
    found, known = {}, set()
    for pin, when in sorted(seen.items(), key=itemgetter(1)):
        for version in manifest["snapshots"].get(pin, {}).values():
            if version not in known:
                known.add(version)
                for row in _committed(repo.dataset(version)):
                    found.setdefault((_place(recorder, row), row["sha256"]), when)
    return found


def waits(given, arrived):
    """How long each file took, and how many never arrived. The digest must be the right one."""
    found, never = [], 0
    for place, file in given.items():
        when = file.survey and arrived.get((place, file.survey.sha256))
        if when is None:
            never += 1
        else:
            found.append(when - file.since)
    return found, never


class Poll(NamedTuple):
    """One poll as it was sent. The times are those of the packets, in nanoseconds."""

    request: int
    response: int
    client: str
    client_port: int
    server: str
    server_port: int
    unit: int
    transaction: int
    function: int
    address: int
    values: tuple

    @property
    def key(self):
        return *self[2:10], len(self.values), self.request


def asked(path, ends, lost):
    """Each poll with whether its request and its response are in files that came. `ends` are the
    times at which one file ended and the next one began."""
    found = []
    for line in path.read_text().splitlines():
        *rest, values = json.loads(line)
        poll = Poll(*rest, tuple(values))
        files = (min(bisect_right(ends, t), len(ends) - 1) + 1 for t in poll[:2])
        found.append((poll, *(n not in lost for n in files)))
    return found


# A reply that was found for a request. The second one could belong to another request.
REPLIED = ("answered", "candidate")


class Found(NamedTuple):
    """One exchange as a search gives it."""

    key: tuple
    outcome: str
    # The time of the response and what it carries.
    response: int | None
    values: tuple
    # Whether the pair is certain.
    sure: bool


def _number(text):
    return None if text is None else int(text)


def exchanges(projection):
    """The exchanges of one replay, each with the values that its response carries."""
    values = collections.defaultdict(list)
    for row in projection["rows"]:
        if row["operation"] == "read":
            start = None if row["address"] is None else row["address"] - row["ordinal"]
            values[row["bundle_sha256"]].append((row["ordinal"], start, row["value"]))
    for row in projection["exchanges"]:
        client, server, span = row["client"], row["server"], row["read"] or row["write"] or {}
        carried = sorted(values.get(row["bundle_sha256"], ()))
        # A value at another address than the one that was asked for is a wrong one.
        right = all(start in (None, span.get("start")) for _, start, _ in carried)
        yield Found(
            (
                *(client["address"], client["port"], server["address"], server["port"]),
                *(row["unit_id"], row["transaction_id"], row["source_function"]),
                *(span.get("start"), span.get("quantity"), _number(row["request_time_ns"])),
            ),
            row["outcome"],
            _number(row["response_time_ns"]),
            tuple(value for _, _, value in carried) if right else (),
            row["association"] == "verified",
        )


def _search(workspace, snapshot, port, start, end):
    """The exchanges on a port in a period, and the page of the search."""
    found = []

    def observe(_unit, _status, _reason, projection):
        for one in exchanges(projection) if projection else ():
            at = one.key[-1] if one.key[-1] is not None else one.response
            if port in (one.key[1], one.key[3]) and (at is None or start <= at < end):
                found.append(one)

    start_ns, end_ns = str(start), str(end)
    request = dict(
        snapshot=snapshot,
        mode="available",
        relation="exchanges",
        page_size=1,
        include_quality=False,
        include_sessions=False,
        limits=semantic_search.MAXIMUM,
        selector=dict(port=port, time_ns=[start_ns, end_ns]),
        where={
            "request_time_ns_ge": start_ns,
            "request_time_ns_lt": end_ns,
            "or": [dict(outcome=outcome) for outcome in REPLIED],
        },
    )
    with workspace.repo.held():
        page = semantic_search.search(workspace, request, read_only=True, observe=observe)
    return found, page


def search(workspace, snapshot, polls, ports):
    """Every exchange on these ports in the time of the polls, from what is decoded already. Also
    the number that the search itself counts, and why it says that something is missing."""
    found, counted, reasons = [], 0, set()
    if polls:
        edges = [polls[n][0].request for n in range(0, len(polls), WINDOW)]
        edges.append(max(poll.response for poll, *_ in polls) + 1)
        for port in ports:
            for start, end in pairwise(edges):
                rows, page = _search(workspace, snapshot, port, start, end)
                found += rows
                counted += page["counts"]["matched"]
                reasons.update(page["reasons"])
    return found, counted, reasons


def _verdict(poll, one):
    """What became of a poll of which both packets came."""
    # Several messages can share an identifier, so that nobody can tell which belong together.
    # Or the reply is in a part of the connection that does not show its request.
    if one.outcome in ("ambiguous", "unresolved", "answered_later"):
        return "uncertain"
    if one.response is None:
        return "missing"
    if one.response != poll.response:
        return "wrong_pair"
    if one.outcome not in REPLIED or one.values != poll.values:
        return "wrong_value"
    return "right" if one.sure else "uncertain"


def compare_polls(asked, found):
    """Hold each poll that was sent against the exchanges that were found."""
    counts = dict.fromkeys(
        ("right", "missing", "duplicated", "wrong_pair", "wrong_value", "uncertain"), 0
    )
    counts |= dict(uncertain_without_a_loss=0, unexpected=0, lost_on_purpose=0)
    there = collections.defaultdict(list)
    for one in found:
        there[one.key].append(one)
    # Since when a connection has a gap. After it nobody can be sure where a message begins.
    gaps, alone = {}, set()
    for poll, *both in asked:
        if not all(both):
            gaps[poll[2:6]] = min(gaps.get(poll[2:6], poll.request), poll.request)
    for poll, request, response in asked:
        rows = there.pop(poll.key, [])
        later = [one for one in rows if one.outcome == "answered_later"]
        if later:
            # The reply is a row of its own then, which knows its request or stands alone.
            alone.add((*poll[2:6], poll.transaction, poll.response))
            if len(rows) > len(later) == 1:
                rows.remove(*later)
        counts["duplicated"] += max(0, len(rows) - 1)
        if not (request and response):
            counts["lost_on_purpose"] += 1
            # Its response stands alone, and a lost one cannot have been found.
            if response:
                alone.add((*poll[2:6], poll.transaction, poll.response))
            counts["missing"] += request and not rows
            counts["wrong_pair"] += any(one.outcome in REPLIED for one in rows)
            continue
        found_as = _verdict(poll, rows[0]) if rows else "missing"
        counts[found_as] += 1
        if found_as == "uncertain":
            counts["uncertain_without_a_loss"] += poll.request < gaps.get(poll[2:6], math.inf)
    for key, rows in there.items():
        for one in rows:
            stands_alone = key[-1] is None and (*key[:4], key[5], one.response) in alone
            counts["unexpected"] += not stands_alone
    answered = sum(one.outcome in REPLIED for one in found)
    return dict(asked=len(asked), answered=answered) | counts
