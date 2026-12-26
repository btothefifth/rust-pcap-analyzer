"""Whether a recorder still writes files. Only the files can say so: one that comes, or one that
changes. The system notes when that was. The time in the file itself can come from another clock,
or be older than a copy, but it says how far apart the files are."""

from itertools import pairwise
from statistics import median

from . import recorder as recorders

# So many seconds without a sign are nothing to speak of, however often a file comes.
SILENT = 60
_FIELDS = {"of", "at", "looked", "changed", "recent"}


def _usable(seen, of, place):
    """Whether these notes are about the same files, and say what this program can read."""
    if not isinstance(seen, dict) or seen.keys() != _FIELDS or seen["of"] != of:
        return False
    recent = seen["recent"]
    if not isinstance(recent, dict) or bool(recent) != (seen["at"] is not None):
        return False
    try:
        "".join(recent).encode()
    except UnicodeEncodeError:
        return False
    times = [seen["looked"], *recent.values()]
    times += [seen[name] for name in ("at", "changed") if seen[name] is not None]
    if not all(type(at) in (int, float) for at in times) or None in map(place, recent):
        return False
    return seen["at"] is None or seen["at"] <= seen["looked"]


def note(seen, files, recorder, now):
    """What is known after another look at the folder. `at` is the last sign of the recorder by
    the clock of this computer, and `changed` the last change that the system of the folder noted.
    `recent` has the last files in their order, also if they have left the folder, with their own
    times."""
    of, place = [recorder.folder, recorder.names.pattern], recorder.names.place
    known = _usable(seen, of, place)
    before = recorders.last(seen["recent"], place) if known else {}
    recent = recorders.last(before | files.recent, place)
    changed = max(files.changed, default=None)
    if not known or seen["at"] is None:
        # Another computer can note the times, and its clock can be ahead.
        at = now if recent and (changed is None or changed > now) else changed
    elif seen["looked"] > now:
        # The clock of this computer was set back.
        at = now
    else:
        at, newer = seen["at"], [n for n in (seen["changed"], changed) if n is not None]
        changed = max(newer, default=None)
        # The clock of the recorder can be set back too. Then its last file says it.
        last = list(recent.items())[-1:] != list(before.items())[-1:]
        if last or changed != seen["changed"]:
            on_time = changed != seen["changed"] and seen["looked"] <= changed <= now
            at = changed if on_time else now
    return dict(of=of, at=at, looked=now, changed=changed, recent=recent)


def said(seen):
    """How long before the last look the last sign was, and the same as a silence if that is much
    longer than usual."""
    if seen["at"] is None:
        return None, None
    ago = round(max(0.0, seen["looked"] - seen["at"]), 3)
    apart = [later - one for one, later in pairwise(seen["recent"].values())]
    if len(apart) < 2:
        return ago, None
    usual = max(0.0, median(apart))
    if ago <= max(SILENT, 3 * usual):
        return ago, None
    return ago, dict(seconds=ago, usual_seconds=round(usual, 3))
