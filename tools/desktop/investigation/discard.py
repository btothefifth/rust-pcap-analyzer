"""List what each snapshot keeps on disk, and discard the ones nothing depends on.

Every import, refresh and label edit adds a snapshot. The snapshots of one rotation share a
store, which stays whole as long as one of them needs it. Discarding is always an explicit
choice.
"""

import re
import shutil
from collections import defaultdict

from ..storage import census
from . import identities, job_key, job_store, retention, rotation
from .common import HEX, Problem, checked, read, sync
from .repository import versions

OPERATIONS = {"snapshots", "discard-snapshots", "remove-inputs"}
# Saved findings that open their snapshot again.
SAVED = ("baselines", "correlations", "evidence-exports", "observations")
# How many of the discarded snapshots a workspace remembers. A document cannot name more than 4,096,
# and one that follows a recorder makes that many in some days.
REMEMBERED = 1000
_DIGEST = re.compile(rb"[0-9a-f]{64}")


def _captures(paths):
    return sum(path.parent.name == "work" for path in paths)


def holders(repo, state):
    """Why each snapshot must stay."""
    held = {pin: [] for pin in state["snapshots"]}
    if state["current_snapshot"]:
        held[state["current_snapshot"]].append(dict(kind="current"))
    for pin_id, event in retention.active(repo.path):
        held.setdefault(event["snapshot_sha256"], []).append(dict(kind="pin", pin=pin_id))
    for folder in SAVED:
        for path in sorted((repo.path / folder).rglob("*")):
            if not path.is_file():
                continue
            name = path.relative_to(repo.path).as_posix()
            for key in {match.decode() for match in _DIGEST.findall(path.read_bytes())}:
                if key in state["snapshots"]:
                    held[key].append(dict(kind="saved_result", file=name))
    return held


def _size(paths):
    return sum(census(path).bytes for path in paths)


def _look(repo, state):
    """The directories of each version, and what is wrong with it as far as names and sizes
    tell. `verify-workspace` reads the files."""
    places, damage = {}, {}
    for version in versions(state):
        try:
            places[version] = repo.places(version)
        except Problem as problem:
            places[version] = set()
            damage[version] = problem.as_dict()
    for lineage in repo.lineages(places.keys() - damage.keys()):
        for version in lineage:
            try:
                rotation.leftovers(repo.dataset(version))
                break  # An earlier version needs only files that this one needs too.
            except Problem as problem:
                damage[version] = problem.as_dict()
    return places, damage


def listing(repo, state):
    held = holders(repo, state)
    places, damage = _look(repo, state)
    everything = set().union(*places.values())
    rows = []
    for pin, inputs in state["snapshots"].items():
        others = set().union(*(places[version] for version in versions(state, {pin})))
        row = dict(snapshot=pin, held_by=held[pin], only_here_bytes=_size(everything - others))
        if found := [damage[version] for version in sorted(damage.keys() & inputs.values())]:
            row["damage"] = found
        rows.append(row)
    # With damage nobody can tell which directory is a leftover.
    unused = None if damage else repo.unused(state)
    return dict(
        snapshots=rows,
        discarded=state.get("discarded", {}),
        interrupted=None if damage else dict(generations=_captures(unused), bytes=_size(unused)),
    )


def _opens(snapshot, data, inputs):
    """Whether a snapshot asks for the replay of a session with these inputs."""
    options = {name: inputs[name] for name in ("part", *job_key.FLAGS) if name in inputs}
    try:
        job = job_key.envelope(snapshot, data, inputs["session"], **options)
    except Problem as error:
        if error.code != "invalid_request":
            raise
        return False  # The session began in a later file.
    return job["inputs"] == inputs


def _evict(repo, state):
    """Drop replay results that only discarded snapshots could open."""
    store = job_store.Store(repo.path)
    kept = defaultdict(list)
    for pin, inputs in reversed(state["snapshots"].items()):
        snapshot = repo.record("snapshots", pin)
        for version in inputs.values():
            data = repo.dataset(version)
            kept[data["entry"]["header_sha256"]].append((snapshot, data))
    evicted = 0
    for directory in sorted(store.jobs.iterdir()):
        # The envelopes of one key differ only in their snapshot and limits.
        path = next((p for p in directory.glob("*.json") if HEX.fullmatch(p.stem)), None)
        if path is None:
            continue
        inputs = read(path)["inputs"]
        if not any(_opens(*source, inputs) for source in kept[inputs["header_sha256"]]):
            evicted += store.evict(directory.name)["outcome"] == "evicted"
    return evicted


def discard(repo, state, chosen):
    held = holders(repo, state)
    for pin in chosen:
        if checked(pin) not in state["snapshots"]:
            raise Problem("snapshot_missing", pin, "list_snapshots")
        if held[pin]:
            raise Problem("snapshot_in_use", pin, "keep_snapshot", held_by=held[pin])
    before = census(repo.path).bytes
    for pin in chosen:
        del state["snapshots"][pin]
    if chosen:
        gone = state.get("discarded", {}) | dict.fromkeys(chosen, state["revision"] + 1)
        # The sort keeps the order of those with the same revision, the last of which are newest.
        state["discarded"] = dict(sorted(gone.items(), key=lambda row: row[1])[-REMEMBERED:])
    # This looks at every store that stays, and refuses before anything has changed.
    repo.unfinished(state)
    unused = repo.unused(state)
    names, freed, unclear = identities.settle(repo, state)
    if chosen or names is not None:
        # From here on nothing opens them. A later run finishes an interrupted cleanup.
        repo.commit(state, names)
    for path in unused:
        shutil.rmtree(path)
    # A store that only older snapshots need gives up what came after them.
    unfinished, _, _ = repo.rewind(state)
    kept = {
        repo.record("snapshots", pin)["analysis"]["annotation_revision"]
        for pin in state["snapshots"]
    }
    for path in (repo.path / "annotations").glob("*.json"):
        # The digest beside it stays, so the revision number is never used again.
        if path.stem not in kept:
            path.unlink()
    for path in (repo.path / "session-views").glob("*/*"):
        if path.name not in state["snapshots"]:
            shutil.rmtree(path)
    evicted = _evict(repo, state)
    for name in ("work", "datasets"):
        sync(repo.path / name)
    return dict(
        discarded=sorted(chosen),
        generations=_captures(unused) + unfinished,
        replay_results=evicted,
        freed_names=freed,
        names_kept=unclear,
        freed_bytes=before - census(repo.path).bytes,
    )


def remove(repo, state, chosen):
    """Leave inputs out of the next refresh. Every snapshot that has them stays as it is."""
    if missing := sorted(set(chosen) - state["inputs"].keys()):
        raise Problem("input_missing", missing[0], "list_inputs")
    for key in chosen:
        del state["inputs"][key]
    if chosen:
        repo.commit(state)
    return dict(removed=sorted(chosen), revision=state["revision"])


def operate(workspace, op, request):
    repo = workspace.repo
    state = repo.load()
    if op == "snapshots":
        if request:
            raise Problem("invalid_request", op, "check_request")
        return listing(repo, state)
    field, action = {
        "discard-snapshots": ("snapshots", discard),
        "remove-inputs": ("inputs", remove),
    }[op]
    chosen = request[field]
    if (
        request.keys() != {field}
        or not isinstance(chosen, list)
        or len(set(map(checked, chosen))) != len(chosen)
    ):
        raise Problem("invalid_request", op, "check_request")
    return action(repo, state, chosen)
