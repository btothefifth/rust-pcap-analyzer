"""From when to when was recorded: which missing files concern a search, and until when somebody
could have seen a reply."""

import hashlib
import math
from functools import lru_cache
from operator import itemgetter

from . import recorder, views
from .common import MAX_DOC, Problem, canonical, confined, digest, parse
from .session_rows import sessions

CLOSURE = "pcap-evidence.session-closure.v1"
# So many connections are named for one missing file. The others are counted.
NAMED = 16
# The ledger still followed a connection with one of these ends when the recording ended.
_FOLLOWED = ("member_end", "capture_end")


def missing(data):
    """The numbers that the missing files have inside of an input."""
    if data["projection"] is None:
        return []
    return [int(r["member"]) for r in data["projection"]["members"] if r["status"] == "gap"]


@lru_cache(maxsize=1 << 16)
def _boundary(directory, run, sha256):
    raw = confined(directory, f"{run}/member.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != sha256:
        raise Problem("identity_mismatch", "member.json", "restore_dependency")
    return parse(raw, MAX_DOC)["context"]["boundary"]


def set_back(data):
    """The numbers of the files before which the clock was set back."""
    if data["projection"] is None:
        return []
    found = []
    for row in data["projection"]["members"]:
        run = data["runs"][str(row["member"])]
        if row["status"] == "gap":
            continue
        if _boundary(data["directory"], run, row["receipt_sha256"]) == "time_reversal":
            found.append(int(row["member"]))
    return found


def _over(row):
    return bool(row and row["tcp"] and all(row["tcp"]["fin_observed"].values()))


def cut(data, member):
    """The connections that were not closed when this missing file came. What they went on with is
    not known."""
    rows = views._read_rows(data, member, "sessions", CLOSURE)
    known = sessions(data)
    found = {row["identity"] for row in rows}
    return {name for name in found if not _over(known.get(name))}


def _recording(data):
    """The capture point, the name and the folder of the recording that these files are a group of,
    and the first of them. None if no recorder wrote them."""
    declared = data.get("declared")
    if declared is None:
        return None
    first = declared["members"][0]["object"]
    title, _, recording = first["version"].partition(" ")
    point = data["entry"]["capture_point"]
    if title != "recorder" or not isinstance(point, str):
        return None
    folder, _, name = first["key"].rpartition("/")
    return (point, recording, folder), name


def _pattern(path, data):
    """How the recorder numbers its files. It is not in the identity of the input, so it may be
    unknown."""
    found = _recording(data)
    if found is None:
        return None
    (point, recording, _), name = found
    try:
        key = digest([recorder.SCHEMA, point, recording])
        _, pattern = recorder.notes(path / "recorders" / f"{key}.json")["seen"]["of"]
        names = recorder.Names(pattern)
        first = names.place(name)
        made = digest([recorder.SCHEMA, "input", recording, pattern, first])
    except (OSError, Problem, ValueError, KeyError, TypeError):
        return None
    return names if made == data["entry"]["epoch"] else None


def _goes_on(path, data, others):
    """Whether one of the other inputs has files that the same recorder wrote after these. If
    nobody knows the order of the two, it can have."""
    found = _recording(data)
    if found is None:
        return False
    recording, name = found
    names = _pattern(path, data)
    for other in others:
        theirs = _recording(other)
        if theirs is None or theirs[0] != recording or other["entry"] == data["entry"]:
            continue
        if names is None or _pattern(path, other) is None:
            return True
        if names.place(theirs[1]) > names.place(name):
            return True
    return False


class _Times:
    """The times around the missing files of an input, as its connections tell them. The clock can
    have been set back, so the order is that of the packets and not that of their times."""

    def __init__(self):
        # The files that a connection began and ended in, its first or last packet, and the time of
        # that or None.
        self.first, self.last = [], []

    def add(self, row):
        # A file on its own has no number.
        born = row.get("birth_member", 1)
        seen = row.get("member", born)
        for side, times in (("first", self.first), ("last", self.last)):
            time = row[side + "_timestamp_ns"]
            # If one of its packets has no time, that can be this one.
            known = time is not None and row["packets_without_timestamp"] == "0"
            times.append((born, seen, int(row[side + "_frame"]), int(time) if known else None))

    def until(self, member=math.inf, back=()):
        """The last packet before this file, or of all. A missing file ends every connection.
        `back` are the files before which the clock was set back. A connection that went on over
        that has times of both clocks, and nobody knows which of them is of its last packet."""
        start = max((n for n in back if n < member), default=0)
        before = [(at, time) for born, n, at, time in self.last if start <= born and n < member]
        return max(before, key=itemgetter(0), default=(0, None))[1]

    def around(self, member, back=()):
        """The last packet before a missing file and the first one after it. None if there is
        none, or if nobody knows."""
        end = min((n for n in back if n > member), default=math.inf)
        after = [(at, time) for born, n, at, time in self.first if born > member and n < end]
        before = self.until(member, back)
        after = min(after, key=itemgetter(0), default=(0, None))[1]
        if None not in (before, after) and before > after:
            return None, None  # The clock was set.
        return before, after


class Recorded:
    """Sees each session of the selected captures, like `LeftOut`. `inputs` are all of the
    workspace, whichever were selected."""

    def __init__(self, path, selector, inputs):
        self.path, self.inputs = path, inputs
        self.named = "sessions" in selector
        self.window = views.Filters(selector).window
        self.times, self.later = {}, {}

    def session(self, key, session, row):
        self.times.setdefault(key, _Times()).add(row)

    def _of(self, key):
        return self.times.get(key) or _Times()

    def missing(self, inputs, found):
        """The missing files that lie in the chosen time or next to it, and those that a found
        connection goes into or comes out of. If that cannot be told, a file is one of them.
        `found` has the sessions of the search with their rows, by input."""
        result = []
        for key, data in inputs:
            gaps = missing(data)
            if not gaps:
                continue
            here, back = found.get(key, {}), set_back(data)
            begun = {}
            for name, row in here.items():
                # Nobody saw it begin, so it began in the last missing file or before that.
                if row["coverage"] != "observed" or (row["tcp"] or {}).get("midstream"):
                    before = [n for n in gaps if n < row.get("birth_member", 1)]
                    if before:
                        begun.setdefault(before[-1], set()).add(name)
            names = _pattern(self.path, data)
            for member in gaps:
                before, after = self._of(key).around(member, back)
                across = here.keys() & cut(data, member) | begun.get(member, set())
                # Somebody who names connections asks for no other one that can be in the file.
                inside = not self.named and self._chosen(before, after)
                if not across and not inside:
                    continue
                file = data["objects"][member - 1]["object"]["key"].rpartition("/")[2]
                place = names and names.place(file)
                result.append(
                    dict(
                        input=key,
                        member=member,
                        file=file,
                        number=place if type(place) is int else None,
                        after_ns=None if before is None else str(before),
                        before_ns=None if after is None else str(after),
                        in_time=inside,
                        sessions=sorted(across)[:NAMED],
                        session_count=len(across),
                    )
                )
        return result

    def _chosen(self, before, after):
        if self.window is None:
            return True
        start, end = self.window
        return (before is None or before <= end) and (after is None or after >= start)

    def _end(self, key, data, back):
        """Until when the files of this input go, and what came then."""
        if key not in self.later:
            self.later[key] = _goes_on(self.path, data, self.inputs.values())
        return self._of(key).until(back=back), "group_end" if self.later[key] else "recording_end"

    def waited(self, inputs, rows):
        """For each row without a reply until when somebody looked for one, why not longer, and
        how long nothing came. If a missing file can hold the reply, the row does not say that
        there is none."""
        by_origin = {
            canonical([data["entry"][k] for k in ("capture_point", "epoch")]): (key, data)
            for key, data in inputs
        }
        result, clocks = [], {}
        for row in rows:
            if row["outcome"] not in ("open", "unanswered"):
                continue
            key, data = by_origin[canonical([row["capture_point"], row["epoch"]])]
            session = sessions(data)[row["session"]]
            born, seen = session.get("birth_member", 1), session.get("member", 1)
            until, why, end = session["last_timestamp_ns"], "connection_end", seen
            if key not in clocks:
                clocks[key] = set_back(data)
            back = clocks[key]
            if row["outcome"] == "open":
                if session["end"]["reason"] in _FOLLOWED:
                    until, why = self._end(key, data, back)
                    end = math.inf
                else:
                    why = "not_followed"
            asked = row["request_time_ns"]
            waited = None if None in (until, asked) else int(until) - int(asked)
            if any(born < n <= end for n in back):
                # Two times of a clock that was set back say nothing about how long that was.
                waited = None
                until = until if end == math.inf else None
            result.append(
                dict(
                    row=row["id"],
                    outcome=row["outcome"],
                    until_ns=None if until is None else str(until),
                    until=why,
                    waited_ns=None if waited is None or waited < 0 else str(waited),
                )
            )
        return result
