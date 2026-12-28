"""From when to when was recorded: which missing files concern a search, and until when somebody
could have seen a reply."""

import hashlib
import math
from functools import lru_cache

from . import recorder, views
from .common import MAX_DOC, Problem, canonical, confined, digest, parse, read_notes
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


def over(row):
    """Whether both sides said that they send nothing more."""
    return bool(row and row["tcp"] and all(row["tcp"]["fin_observed"].values()))


def followed(row):
    """Whether the connection was still open when the recording ended."""
    return row["end"]["reason"] in _FOLLOWED and not over(row)


def cut(data, member):
    """The connections that were not closed when this missing file came. What they went on with is
    not known."""
    rows = views._read_rows(data, member, "sessions", CLOSURE)
    known = sessions(data)
    found = {row["identity"] for row in rows}
    return {name for name in found if not over(known.get(name))}


def recording(key, data):
    """What an input has in common with all others of the same recording: the capture point and the
    name of the recording. Any other input is alone."""
    declared, point = data.get("declared"), data["entry"]["capture_point"]
    if declared is not None and isinstance(point, str):
        title, _, name = declared["members"][0]["object"]["version"].partition(" ")
        if title == "recorder":
            return point, name
    return (key,)


def pattern(path, data):
    """How the recorder numbers its files. This can be unknown."""
    declared, about = data.get("declared"), recording(None, data)
    if len(about) == 1:
        return None
    point, name = about
    try:
        key = digest([recorder.SCHEMA, point, name])
        _, files = read_notes(path / "recorders" / f"{key}.json")["seen"]["of"]
        names = recorder.Names(files)
        first = names.place(declared["members"][0]["object"]["key"].rpartition("/")[2])
        made = digest([recorder.SCHEMA, "input", name, files, first])
    except (OSError, Problem, ValueError, KeyError, TypeError):
        return None
    return names if made == data["entry"]["epoch"] else None


class _Times:
    """The times of the packets in the files of an input, as its connections tell them."""

    def __init__(self):
        # By the first and the last file of a connection. It says its times only for both together.
        self.seen = {}
        # The files with packets whose time nobody knows.
        self.unknown = set()

    def add(self, row):
        # A file on its own has no number.
        born, seen = row.get("birth_member", 1), row.get("member", 1)
        first, last = row["first_timestamp_ns"], row["last_timestamp_ns"]
        if None in (first, last) or int(row["packets_without_timestamp"]):
            self.unknown.update((born, seen))
        if None not in (first, last):
            old = self.seen.get((born, seen), (int(first), int(last)))
            self.seen[born, seen] = min(old[0], int(first)), max(old[1], int(last))

    def until(self, back, member=math.inf):
        """The last packet before this file, or of all. A missing file ends every connection.
        `back` are the files before which the clock was set back. Only the times after the last
        of them count."""
        start = max((n for n in back if n < member), default=0)
        times = [last for (born, n), (_, last) in self.seen.items() if start <= born and n < member]
        known = all(n >= member for n in self.unknown)
        return max(times) if times and known else None

    def around(self, member, back):
        """The last packet before a missing file and the first one after it. None if there is
        none, or if nobody knows."""
        end = min((n for n in back if n > member), default=math.inf)
        after = [first for (born, n), (first, _) in self.seen.items() if born > member and n < end]
        before, known = self.until(back, member), all(n < member for n in self.unknown)
        after = min(after) if after and known else None
        if None not in (before, after) and before > after:
            return None, None  # The clock was set.
        return before, after


class Recorded:
    """Sees each session of the selected captures, like `LeftOut`."""

    def __init__(self, path, selector):
        self.path = path
        self.named = "sessions" in selector
        self.window = views.Filters(selector).window
        self.times, self.inputs = {}, {}

    def session(self, key, session, row):
        self.times.setdefault(key, _Times()).add(row)

    def _over(self, key):
        return self.times.get(key) or _Times()

    def missing(self, inputs, found, reasons, everything):
        """The missing files that lie in the chosen time or next to it, and those that a found
        connection goes into or comes out of. If that cannot be told, a file is one of them.
        `found` has the sessions of the search with their rows, by input. `reasons` has more of
        them for some files, also of inputs that nobody chose, which are in `everything`."""
        result, chosen = [], {key for key, _ in inputs}
        more = sorted({key for key, _ in reasons} - chosen)
        for key, data in [*inputs, *((key, everything[key]) for key in more)]:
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
            names = pattern(self.path, data)
            for member in gaps:
                before, after = self._over(key).around(member, back)
                across = here.keys() & cut(data, member) | begun.get(member, set())
                across |= reasons.get((key, member), set())
                # Somebody who names connections asks for no other one that can be in the file.
                inside = not self.named and key in chosen and self._chosen(before, after)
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
                    until, why, end = self._over(key).until(back), "recording_end", math.inf
                else:
                    why = "not_followed"
            asked = row["request_time_ns"]
            waited = None if None in (until, asked) else int(until) - int(asked)
            if any(born < n <= end for n in back):
                # Two times of a clock that was set back say nothing about how long that was.
                waited = None
                until = until if why == "recording_end" else None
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
