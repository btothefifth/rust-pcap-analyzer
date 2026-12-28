"""Give up the oldest inputs of a recorder, if its description says how many files to keep.

Only whole inputs go, and only the copy in this workspace. Nothing here touches the folder of the
recorder. New snapshots go on without such an input at once. Those that still have it stay a
while for the people who look at them, and for good if something cites them."""

import math
import time
from collections import Counter
from contextlib import suppress

from . import discard, recorder
from .common import Problem

# So many seconds pass before the snapshots with a removed input go too.
GRACE = 600
# Look this often whether some can go.
EVERY = 60
# How long a step waits for the people who read beside it. Otherwise it tries again later.
PATIENCE = 5
# Nobody follows a recorder any more whose notes are so old. Each step writes them.
ABANDONED = 3600
SHOWN = 5


def clock():
    """Seconds that no change of the time of day moves. They begin again with the computer."""
    return time.monotonic()


def notes(found=None, numbered=True):
    """New ones, or these if they can be used."""
    new = dict(
        since=time.time(),
        looked=None,
        inputs=0,
        files=0,
        through=None,
        # What was given up and is still in some snapshot.
        left={},
        # The files in the folder that were given up. Others with such numbers are new.
        seen=[],
        # Whether something may be left of what was discarded.
        unfinished=False,
        error=None,
    )
    number, none = (int, float), type(None)
    kinds = dict(
        since=number,
        looked=(*number, none),
        inputs=int,
        files=int,
        through=(int if numbered else str, none),
        left=dict,
        seen=list,
        unfinished=bool,
        error=(dict, none),
    )
    row = dict(first=object, last=object, files=int, since=number, mark=(*number, none))

    def fits(value, kinds):
        return (
            isinstance(value, dict)
            and all(name in value and isinstance(value[name], kind) for name, kind in kinds.items())
            and all(math.isfinite(one) for one in value.values() if isinstance(one, float))
        )

    usable = fits(found, kinds) and all(fits(one, row) for one in found["left"].values())
    return found if usable and all(isinstance(one, str) for one in found["seen"]) else new


def _files(one):
    return sum(row["status"] != "gap" for row in one.data["objects"])


def due(inputs, keep):
    """Those with at least so many files after them. So the last one always stays."""
    after, found = 0, []
    for one in reversed(inputs):
        if after >= keep:
            found.append(one)
        after += _files(one)
    return found[::-1]


def past(one, inputs, keep):
    """Whether the rule would have given up one that is not among these any more."""
    return one.places[-1] < inputs[0].places[0] and sum(map(_files, inputs)) >= keep


def give_up(kept, inputs):
    """Note that these go. One that was noted before the program was killed counts once."""
    for one in inputs:
        if one.key not in kept["left"]:
            kept["inputs"] += 1
            kept["files"] += _files(one)
            _keep(kept, one)


def _keep(kept, one):
    last = one.places[-1]
    kept["through"] = last if kept["through"] is None else max(kept["through"], last)
    kept["left"][one.key] = dict(_named(one), since=time.time(), mark=None)


def _named(one):
    return dict(first=one.places[0], last=one.places[-1], files=_files(one))


def _others(path, mine):
    """What the notes of all recorders say: the snapshots that their decoding works on or has
    finished before, of which it needs neither afterwards, and the inputs that they gave up."""
    busy, gone, found = set(), set(), [mine]
    for other in path.parent.glob("*.json"):
        # Notes that cannot be read are begun again, and so is their round.
        state = recorder.notes(other) if other != path else None
        # Without a follower nobody can tell whether its description still says so.
        with suppress(OSError):
            if state and abs(time.time() - other.stat().st_mtime) < ABANDONED:
                found.append(state)
    for state in found:
        with suppress(KeyError, TypeError, AttributeError):
            if state["round"]:
                busy |= {state[name]["snapshot"] for name in ("round", "decoded") if state[name]}
        with suppress(KeyError, TypeError, AttributeError):
            gone |= state["expired"]["left"].keys()
    return busy, gone


def _wait(kept, state, now):
    """The ten minutes begin when the current snapshot goes on without an input."""
    current = state["snapshots"].get(state["current_snapshot"], {})
    for key, row in kept["left"].items():
        if key in current:
            row["mark"] = None
        elif row["mark"] is None or row["mark"] > now:
            row |= dict(since=time.time(), mark=now)


def _choose(repo, state, kept, ready, busy, gone):
    """The snapshots that can go, the oldest first."""
    chosen, held, newest = [], discard.holders(repo, state), {}
    still = Counter(row for inputs in state["snapshots"].values() for row in inputs.items())
    for key in ready:
        kept["left"][key]["held_by"] = []

    def only(row):
        """Whether nobody gave up a capture by a rule, and only this snapshot has all of it. An
        input grows, so an earlier snapshot can have the same one with fewer files."""
        key, version = row
        if key in gone or key in state["inputs"] or still[row] > 1:
            return False
        if key not in newest:
            newest[key] = repo.latest(state, key)
        return version == newest[key]

    for pin, inputs in state["snapshots"].items():
        if not (mine := ready & inputs.keys()):
            continue
        last = [key for key, version in inputs.items() if only((key, version))]
        reasons = held[pin] + [dict(kind="only_here", input=key) for key in last]
        if pin == state["current_snapshot"] and not state["inputs"]:
            # A person can discard it then, and no rule does.
            reasons.append(dict(kind="current"))
        if pin in busy:
            reasons.append(dict(kind="decoding"))
        if not reasons:
            chosen.append(pin)
            still.subtract(inputs.items())
        for key in mine:
            shown = kept["left"][key]["held_by"]
            shown += [row for row in reasons if row not in shown][: SHOWN - len(shown)]
    return chosen


def clean(workspace, path, mine, find, *, urgent=False):
    """Discard the snapshots that only an input which was given up keeps back. `find` tells of
    a key whether it is an input of this recorder that is past its time. `mine` are the notes that
    `path` gets after this step. Return what went."""
    repo, now, kept = workspace.repo, clock(), mine["expired"]
    state = repo.load()
    _wait(kept, state, now)
    looked = kept["looked"]
    if not urgent and looked is not None and 0 <= now - looked < EVERY:
        return None
    kept["looked"] = now
    removed = _removed(state)
    # Look at all of them again. The notes can be lost, and a person can have removed one, or
    # others that were newer, or changed the rule.
    past = {key: one for key in removed if (one := _newest(repo, state, key, find))}
    for key in past.keys() - kept["left"].keys():
        _keep(kept, past[key])
    kept["left"] = {key: row for key, row in kept["left"].items() if key in past}
    _wait(kept, state, now)
    ready = {
        key
        for key, row in kept["left"].items()
        if row["mark"] is not None and (urgent or now - row["mark"] >= GRACE)
    }
    chosen = []
    if ready:
        busy, gone = _others(path, mine)
        chosen = _choose(repo, state, kept, ready, set() if urgent else busy, gone)
    if not chosen and not kept["unfinished"]:
        kept["error"] = None
        return None
    with workspace.removing(PATIENCE) as alone:
        if not alone:
            return None
        # If deleting fails on the way, the next look does the rest, also without a new choice.
        kept["unfinished"] = True
        found = discard.discard(repo, state, chosen)
    kept |= dict(unfinished=False, error=None)
    after = {key for inputs in state["snapshots"].values() for key in inputs}
    kept["left"] = {key: row for key, row in kept["left"].items() if key in after}
    return dict(discarded=len(chosen), freed_bytes=found["freed_bytes"])


def _newest(repo, state, key, find, *stay):
    """What `find` tells of the newest version. While its record is damaged that is nothing."""
    try:
        version = repo.latest(state, key)
    except (Problem, OSError):
        return None
    return find(key, version, *stay)


def _removed(state):
    """The inputs that only earlier snapshots have."""
    kept = {key for inputs in state["snapshots"].values() for key in inputs}
    return kept - state["inputs"].keys()


def report(kept, keep, inputs, repo, state, find):
    if keep is None:
        return None
    removed, going = _removed(state), due(inputs, keep)
    # The step looks for these after the others went.
    stay = inputs[len(going) :]
    forgotten = [
        one
        for key in removed - kept["left"].keys()
        if (one := _newest(repo, state, key, find, stay))
    ]
    there = [(key, row) for key, row in kept["left"].items() if key in removed]
    left = sorted(there, key=lambda item: item[1]["since"])
    shown = ("first", "last", "files", "since")
    return dict(
        keep_files=keep,
        since=kept["since"],
        inputs=kept["inputs"],
        files=kept["files"],
        through=kept["through"],
        # The status changes nothing, so it shows beforehand what a step will do. A person can have
        # removed some of these before.
        next=[
            dict(input=one.key, **_named(one))
            for one in sorted(forgotten + going, key=lambda one: one.places[0])
        ],
        still_there=[
            dict({name: row[name] for name in shown}, input=key, held_by=row.get("held_by", []))
            for key, row in left
        ],
        error=kept["error"],
    )
