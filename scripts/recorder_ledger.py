"""What a recorder wrote, and whether a workspace holds exactly that.

One side of each comparison is the book of the writer of synthetic traffic, or what this module
reads from the files of a real recorder itself. It never comes from the programs that are checked.
Totals are not enough: one lost and one doubled record have the right sum. So everything here goes
by the identity of a file, a packet or a connection. The results are counts, without address or
name. The messages have a module of their own, `recorder_messages`."""

import collections
import hashlib
import json
import os
import queue
import struct
import threading
import time
from array import array
from operator import itemgetter
from pathlib import Path
from typing import NamedTuple

from scripts.recorder_book import NOBODY, RECORD, UNTIMED, Record, records
from tools.desktop.investigation.recorder import CHECKSUM

# How often the folder of a real recorder is listed.
GLANCE = 0.5
# The byte order of a classic file, and how many nanoseconds one step of its clock has.
_PCAP = {
    bytes.fromhex(magic): of_file
    for magic, of_file in (
        ("d4c3b2a1", ("<", 1000)),
        ("4d3cb2a1", ("<", 1)),
        ("a1b2c3d4", (">", 1000)),
        ("a1b23c4d", (">", 1)),
    )
}
_PCAPNG = bytes.fromhex("0a0d0d0a")
_SECTION, _INTERFACE, _OLD, _SIMPLE, _STATISTICS, _ENHANCED = 0x0A0D0D0A, 1, 2, 3, 5, 6
_NAME, _DROPS = 2, (5, 7)  # By the interface and by the system.
_RESOLUTION, _OFFSET = 9, 14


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


def _record(offset, raw, time, kept, size):
    return RECORD.pack(offset, len(raw), time, kept, size, NOBODY, hashlib.sha256(raw).digest())


def _pcap(stream, of_file, note):
    endian, step = of_file
    _exactly(stream, 20)
    record = struct.Struct(endian + "IIII")
    packets = cut = 0
    at = 24
    while head := stream.read(16):
        if len(head) < 16:
            raise _Damaged
        seconds, fraction, kept, size = record.unpack(head)
        raw = head + _exactly(stream, kept)
        note(_record(at, raw, seconds * 10**9 + fraction * step, kept, size))
        at += len(raw)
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


def _clock(options, endian):
    """How many steps of its clock an interface has in a second, and where that begins."""
    code = options.get(_RESOLUTION, b"\x06")[0]
    (begin,) = struct.unpack(endian + "q", options.get(_OFFSET, bytes(8)))
    return (2 if code & 128 else 10) ** (code & 127), begin


def _nanoseconds(clock, high, low):
    steps, begin = clock
    time, rest = divmod((high << 32 | low) * 10**9, steps)
    return UNTIMED if rest else time + begin * 10**9


def _pcapng(stream, note):
    packets = cut = section = at = 0
    endian, limits, names, clocks, drops = "<", [], [], [], {}
    stream.seek(0)
    while head := stream.read(8):
        if head[:4] == _PCAPNG:
            order = _exactly(stream, 4)
            endian = "<" if order == bytes.fromhex("4d3c2b1a") else ">"
            section, limits, names, clocks = section + 1, [], [], []
            head += order
        if len(head) < 8:
            raise _Damaged
        kind, size = struct.unpack(endian + "II", head[:8])
        if size < 12 or size % 4:
            raise _Damaged
        body = _exactly(stream, size - len(head) - 4)
        if _exactly(stream, 4) != head[4:8]:
            raise _Damaged
        raw, begin = head + body + head[4:8], at
        at += size
        if kind == _INTERFACE:
            link, limit = struct.unpack_from(endian + "H2xI", body)
            limits.append(limit)
            options = dict(_options(body[8:], endian))
            clocks.append(_clock(options, endian))
            name = link, options.get(_NAME)
            # Several can have the same name, and then their order tells them apart.
            names.append((*name, sum(known[:2] == name for known in names)))
        elif kind in (_ENHANCED, _OLD):
            n, high, low, kept, whole = struct.unpack_from(endian + "IIIII", body)
            if kind == _OLD:
                # Its second half says how many packets were lost.
                (n,) = struct.unpack_from(endian + "H", body)
            if n >= len(clocks):
                raise _Damaged
            note(_record(begin, raw, _nanoseconds(clocks[n], high, low), kept, whole))
            packets += 1
            cut += kept < whole
        elif kind == _SIMPLE:
            (whole,) = struct.unpack_from(endian + "I", body)
            most = limits[0] if limits and limits[0] else whole
            note(_record(begin, raw, UNTIMED, min(most, whole), whole))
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


def survey(path, note=lambda record: None):
    """Read one file without the programs that are checked. `note` gets each of its records."""
    with path.open("rb") as stream:
        sha = hashlib.file_digest(stream, "sha256").hexdigest()
        size = stream.tell()
        stream.seek(0)
        magic = stream.read(4)
        try:
            if magic == _PCAPNG:
                found = _pcapng(stream, note)
            elif magic in _PCAP:
                found = _pcap(stream, _PCAP[magic], note)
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

    def __init__(self, root, recorder, lists=None):
        super().__init__(name="inventory", daemon=True)
        self.folder, self.recorder = root / recorder.folder, recorder
        # Where the records of each file are noted, because the recorder can remove it.
        self.lists, self.noted = lists, {}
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
                self.surveys[place] = self._read(place, self.folder / name)
            except OSError:
                self.surveys[place] = None  # The recorder removed it, or nobody may read it.

    def _read(self, place, path):
        if self.lists is None:
            return survey(path)
        self.noted[place] = self.lists / f"{len(self.noted)}.records"
        with self.noted[place].open("wb") as out:
            return survey(path, out.write)

    def records(self, place):
        """What was read of a file, record by record."""
        return records(self.noted[place]) if place in self.noted else None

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
    # Of each record, where the index has it, how long it is there and its digest.
    index: list | None = None
    # The records of the copy that the workspace keeps, as this module reads them.
    records: list | None = None
    # The two ends of the session of each packet, in the order of `frames`, or None.
    ends: list | None = None
    # How many packets are in no session, by the reason for that, or None without one.
    alone: dict | None = None
    # The copy itself.
    source: Path | None = None


def _lines(path):
    with path.open("rb") as stream:
        yield from map(json.loads, stream)


def _sessions(run):
    """The packets of each session, and those in none. They are the numbers in the file."""
    numbers = array("Q", (run / "session-frames.bin").read_bytes())
    if struct.pack("=H", 1) != struct.pack("<H", 1):
        numbers.byteswap()
    found, ends, alone = array("Q"), [], collections.Counter()
    for row in _lines(run / "sessions.ndjson"):
        at, count = (int(row["frames"][name]) for name in ("offset", "count"))
        found += numbers[at : at + count]
        two = frozenset(
            (row[side]["address"], row[side]["port"]) for side in ("initiator", "responder")
        )
        ends += [(row["transport"], two)] * count
    for row in _lines(run / "unassigned-frames.ndjson"):
        found.append(int(row["frame"]))
        ends.append(None)
        alone[row.get("reason")] += 1
    return found, ends, alone


# One entry of the index, and what is around all of them. See crates/index/src/range.rs.
_ENTRY, _HEAD, _FOOT = struct.Struct("<QQIIII32s"), 10, 48


def index(path):
    """Where the index of the workspace has each record, by its number."""
    raw = path.read_bytes()
    (count,) = struct.unpack_from("<Q", raw, len(raw) - _FOOT + 8)
    entries = memoryview(raw)[_HEAD : _HEAD + count * _ENTRY.size]
    return [(n, at, size, sha) for n, at, size, _, _, _, sha in _ENTRY.iter_unpack(entries)]


def _committed(data):
    return [row for row in data["objects"] if row["status"] == "committed"]


def _place(recorder, row):
    return recorder.names.place(row["object"]["key"].rpartition("/")[2])


def places(inputs, recorder):
    """The number of a file in the recording, by its number in an input and the name of that: a
    row of a search has its epoch, and a session its key."""
    return {
        (name, row["member"]): _place(recorder, row)
        for key, data in inputs.items()
        for row in _committed(data)
        for name in (key, data["entry"]["epoch"])
    }


def held(repo, inputs, recorder):
    """One file after the other, because a long run has too many packets for the memory."""
    for data in inputs.values():
        for row in _committed(data):
            n, folder = row["member"], data["directory"]
            run, noted = folder / data["runs"][str(n)], bytearray()
            source = folder / f"sources/{n}.pcap"
            stored = survey(source, noted.extend)
            frames, ends, alone = _sessions(run)
            yield Held(
                *(_place(recorder, row), stored, frames, index(run / "range-index.bin")),
                *(list(map(Record._make, RECORD.iter_unpack(noted))), ends, alone, source),
            )


def compare_files(given, held, lost=(), later=()):
    """Hold each file and each packet that was written against what the workspace has. `lost`
    are the places of the files that never came on purpose."""
    files = dict.fromkeys(("missing", "changed", "duplicated", "unexpected", "unread"), 0)
    packets = dict.fromkeys(("missing", "repeated", "unexpected", "without_a_reason"), 0)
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
        packets["without_a_reason"] += (one.alone or {}).get(None, 0)
        if expected and first:
            packets["unexpected"] += beyond
            packets["missing"] += count - (len(numbers) - beyond)
        else:
            packets["unexpected"] += len(numbers)
    for place in given.keys() - seen:
        files["missing"] += 1
        packets["missing"] += (given[place].survey and given[place].survey.packets) or 0
    return files, packets


class Records:
    """Each record that was written, held against the one that the workspace has under its number:
    where it is, its time, its two lengths, all its bytes, and the session that it is in."""

    def __init__(self, noted, ends=None):
        # `noted` gives the records of a file by its place, or None if nobody noted them. `ends`
        # has the transport and the two ends of each connection, if they are known.
        self.noted, self.ends = noted, ends
        names = "compared", "other_place", "other_bytes", "other_time", "other_length"
        self.counts = dict.fromkeys(names, 0) | dict(not_compared=0)
        if ends is not None:
            self.counts["other_session"] = 0

    def add(self, one):
        written = self.noted(one.place)
        if written is None or one.index is None:
            self.counts["not_compared"] += len(one.frames)
            return
        written = list(written)
        entries = {n: rest for n, *rest in one.index}
        # Two entries of one number, or numbers that the file does not have.
        self.counts["other_place"] += len(one.index) - len(entries)
        self.counts["other_place"] += len(entries.keys() - range(1, len(written) + 1))
        for n, record in enumerate(written, 1):
            self.counts["compared"] += 1
            at, length, sha = entries.get(n, (None, None, None))
            self.counts["other_place"] += (at, length) != (record.offset, record.length)
            copy = one.records[n - 1] if n <= len(one.records) else None
            self.counts["other_bytes"] += not (copy and sha == copy.sha256 == record.sha256)
            self.counts["other_time"] += not (copy and copy.time == record.time)
            self.counts["other_length"] += not (
                copy and (copy.kept, copy.size) == (record.kept, record.size)
            )
        if self.ends is not None:
            for n, ends in zip(one.frames, one.ends, strict=True):
                if ends and 1 <= n <= len(written):
                    owner = written[n - 1].connection
                    self.counts["other_session"] += ends != self.ends.get(owner)


# How many pages of packets a check asks for at most, and how many packets one has.
PAGES, EACH = 300, 100


def _pages(rows):
    """Some pages of the packets of these sessions, spread over all of them, and whether they
    are all."""
    pages = [(row, at) for row in rows for at in range(0, int(row["frame_count"]), EACH)]
    if len(pages) <= PAGES:
        return pages, True
    return [pages[n * len(pages) // PAGES] for n in range(PAGES)], False


def given_back(call, snapshot, rows, place, noted, ends=None):
    """Hold packets as the public list of a session gives them against the records that were
    written. `rows` are the sessions, and `place` gives the file of an input and its member."""
    names = "compared", "missing", "repeated", "other_time", "other_length", "other_bytes"
    counts = dict.fromkeys(names, 0) | dict(not_compared=0)
    if ends is not None:
        counts["other_session"] = 0
    pages, whole = _pages(rows)
    found = collections.defaultdict(list)
    for row, at in pages:
        page = call("session-packets", dict(snapshot=snapshot, link=row["link"], offset=at))
        counts["missing"] += min(EACH, int(row["frame_count"]) - at) - len(page["packets"])
        two = frozenset((row[s + "_ip"], row[s + "_port"]) for s in ("initiator", "responder"))
        for packet in page["packets"]:
            file = place[row["link"]["input"], packet["member"]]
            found[file].append((int(packet["frame"]), packet, (row["transport"], two)))
    for file, packets in found.items():
        written = noted(file)
        if written is None:
            counts["not_compared"] += len(packets)
            continue
        packets.sort(key=itemgetter(0))
        counts["repeated"] += len(packets) - len({n for n, _, _ in packets})
        wanted, records = {n for n, _, _ in packets}, {}
        for n, record in enumerate(written, 1):
            if n in wanted:
                records[n] = record
        for n, packet, two in packets:
            record = records.get(n)
            counts["compared"] += 1
            sizes = packet["captured_bytes"], packet["original_bytes"]
            time = packet["timestamp_ns"]
            time = UNTIMED if time is None else int(time)
            faults = dict(
                other_time=not record or time != record.time,
                other_length=not record or sizes != (record.kept, record.size),
                other_bytes=not record or packet["record_sha256"] != record.sha256.hex(),
            )
            if ends is not None:
                faults["other_session"] = not record or two != ends.get(record.connection)
            for name, fault in faults.items():
                counts[name] += int(fault)
    return dict(pages=len(pages), all_pages=whole) | counts


def compare_sessions(connections, rows, lost=(), cut=lambda connection: False):
    """Hold each connection against the sessions that a search lists: how many there are, their
    packets and the bytes of their payload. `cut` says whether something is missing of one on
    purpose. Then it can be in several sessions, but nothing of it may be missing."""
    names = "right", "missing", "divided", "other_packets", "other_bytes", "unexpected"
    counts = dict(written=0, held=len(rows)) | dict.fromkeys(names, 0)
    there = collections.defaultdict(list)
    for row in rows:
        two = frozenset((row[s + "_ip"], row[s + "_port"]) for s in ("initiator", "responder"))
        there[row["transport"], two].append(row)
    sent = collections.defaultdict(list)
    for connection in connections:
        came = [each for file, each in connection.files.items() if file not in lost]
        if came:
            totals = [sum(column) for column in zip(*came, strict=True)]
            two = connection.transport, frozenset(connection.ends)
            sent[two].append((totals, cut(connection)))
    for two, each in sent.items():
        counts["written"] += len(each)
        found = there.pop(two, [])
        packets, size = (sum(totals[n] for totals, _ in each) for n in range(2))
        faults = dict(
            missing=max(0, len(each) - len(found)),
            divided=0 if any(gap for _, gap in each) else max(0, len(found) - len(each)),
            other_packets=packets != sum(int(row["frame_count"]) for row in found),
            other_bytes=size != sum(int(row["payload_bytes"]) for row in found),
        )
        for name, fault in faults.items():
            counts[name] += int(fault)
        counts["right"] += 0 if any(faults.values()) else len(each)
    counts["unexpected"] = sum(map(len, there.values()))
    return counts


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
