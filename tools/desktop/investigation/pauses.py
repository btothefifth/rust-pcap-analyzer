"""Where a recorder stood still between two files of a recording, as far as the files say so.

It counts the packets that it lost from its start, so a lower count means that it was started again.
It can also write into its files when it began and when it ended. If time is missing between
the two, it stopped, or somebody set its clock, which looks the same. Without any of that there
is only a long time without a packet, which a quiet network has too. If it is much longer than most
others nearby, a pause is likely, and nothing more is said."""

from statistics import median
from typing import NamedTuple

from .recorder_counts import COUNTERS

SECOND = 10**9
MINUTE = 60 * SECOND
# So many steps from one file to the next, before and after a pause, say what is usual.
NEAR = 10


class Pause(NamedTuple):
    # It is after this file, counted from 0 in what was asked about.
    after: int
    # And before this one. Most often that is the next one. Between them can be files without a
    # count, and then nobody knows where among them it is.
    file: int
    # From when to when it can have been. None if the clock was set back, or no time is known.
    start: int | None
    end: int | None
    # Whether the recorder stopped for sure.
    stopped: bool
    because: str

    @property
    def told(self):
        """Whether the files say more than that nothing came. Then packets can be missing."""
        return self.because != "longer_than_usual"


class _Step(NamedTuple):
    """From one file with packets to the next one."""

    after: int
    file: int
    before: dict
    now: dict

    @property
    def silence(self):
        return int(self.now["first_ns"]) - int(self.before["last_ns"])

    @property
    def apart(self):
        return int(self.now["first_ns"]) - int(self.before["first_ns"])


def _restarts(figures):
    """Between which files a count of lost packets fell: the last one with the higher count, and
    the one with the lower. A recorder that was killed leaves a file without any."""
    counts = {}
    for n, now in enumerate(figures):
        # A file can have several sections, each with its own count.
        first, last = {}, {}
        for row in now["interfaces"] if now else ():
            kind = row["name"], row["link_type"], row["nth"]
            for name in COUNTERS:
                if row[name] is not None:
                    first.setdefault((kind, name), int(row[name]))
                    last[kind, name] = int(row[name])
        fell = [counts[k][1] for k in first if k in counts and first[k] < counts[k][0]]
        if fell:
            yield max(fell), n
            counts.clear()
        counts |= {k: (value, n) for k, value in last.items()}


def _edge(row, which, *names):
    times = [int(row[name]) for name in names if row[name] is not None]
    return which(times) if times else None


def _ended(row):
    # Some recorders say when the file ends and others when all of them do. A recorder that went on
    # leaves no time out in both cases.
    return _edge(row, max, "last_ns", "ended_ns")


def _began(row):
    return _edge(row, min, "first_ns", "began_ns")


def _known(figures, files):
    """What the files tell of a stop."""
    # For each file the last time until then, and the first one from there on.
    until, since = [None] * len(files), [None] * len(files)
    last = first = None
    for n, row in enumerate(files):
        until[n] = last = last if row is None or (time := _ended(row)) is None else time
    for n, row in reversed(list(enumerate(files))):
        since[n] = first = first if row is None or (time := _began(row)) is None else time
    found = []
    for after, n in _restarts(figures):
        start, end = until[after], since[n]
        if None in (start, end) or start > end:
            start = end = None
        found.append(Pause(after, n, start, end, True, "counts_fell"))
    fell = {(one.after, one.file): i for i, one in enumerate(found)}
    for n in range(1, len(files)):
        before, now = files[n - 1], files[n]
        if None in (before, now) or None in (before["ended_ns"], now["began_ns"]):
            continue
        start, end = _ended(before), _began(now)
        # It may need a moment to begin a file.
        if end - start > SECOND:
            pause = Pause(n - 1, n, start, end, False, "recorder_times")
            if (i := fell.get((n - 1, n))) is not None:
                found[i] = pause._replace(stopped=True)
            else:
                found.append(pause)
    return found


def _quartiles(numbers):
    """Between these is the middle half. Of a few numbers they are the lowest and the highest."""
    numbers = sorted(numbers)
    return numbers[len(numbers) // 4], numbers[(3 * len(numbers) - 1) // 4]


def _unusual(step, near):
    """Whether nothing was recorded for much longer than between and in the files nearby. A quarter
    of them can have a pause as well."""
    # The clock was set back between the others.
    near = [one for one in near if one.silence >= 0]
    if len(near) < 2:
        return False
    _, silence = _quartiles(one.silence for one in near)
    apart = [one.apart for one in near]
    low, high = _quartiles(apart)
    longest = max(int(f["last_ns"]) - int(f["first_ns"]) for s in (step, *near) for f in s[2:])
    if 2 * max(high, longest) <= 3 * low:
        # The files come regularly, and here half of one or more is missing.
        return step.silence > silence + median(apart) / 2
    return step.silence > 3 * max(silence, longest)


def between(figures):
    """The pauses between files that follow each other. Each file has what `recorder_counts` keeps
    of it, or None if it is missing or was imported without that."""
    # An earlier version kept the counts and no time.
    files = [row if row and "ended_ns" in row else None for row in figures]
    found = _known(figures, files)
    covered = {n for one in found for n in range(one.after + 1, one.file + 1)}
    steps, last = [], None
    for n, now in enumerate(files):
        if now is None:
            last = None
            continue
        if now["first_ns"] is None:
            continue
        if last is not None and covered.isdisjoint(range(last + 1, n + 1)):
            steps.append(_Step(last, n, files[last], now))
        last = n
    for i, step in enumerate(steps):
        # A file between them shows that the recorder went on.
        if step.file == step.after + 1 and step.silence > MINUTE:
            if _unusual(step, steps[max(0, i - NEAR) : i] + steps[i + 1 : i + 1 + NEAR]):
                start, end = int(step.before["last_ns"]), int(step.now["first_ns"])
                found.append(Pause(*step[:2], start, end, False, "longer_than_usual"))
    return sorted(found, key=lambda one: (one.file, one.after))


def view(pause):
    return dict(
        from_ns=None if pause.start is None else str(pause.start),
        until_ns=None if pause.end is None else str(pause.end),
        stopped=pause.stopped,
        because=pause.because,
    )


def figures(data):
    """What is kept of each file of an input, in order. None for a missing one."""
    known = data.get("figures", {})
    return [
        known.get(n) if row["status"] != "gap" else None for n, row in enumerate(data["objects"], 1)
    ]


def reasons(found):
    """Why a search with these is not complete. One that is only likely is no reason."""
    if any(row["stopped"] for row in found):
        yield "recorder_stopped"
    if any(not row["stopped"] and row["because"] == "recorder_times" for row in found):
        yield "recorder_stopped_or_clock_set"
