"""List what each snapshot keeps on disk, and discard the ones nothing depends on.

Every import, refresh and label edit adds a snapshot. The snapshots of one rotation share a
store, which stays whole as long as one of them needs it. Discarding is always an explicit
choice.

What people made stays, because nothing else has it: the label sets, the register maps, and
where the devices listen. The last snapshot leaves its choice of them to the next one. A label
set goes only if somebody names it and nothing uses it.
"""

import re
import shutil
from collections import Counter, defaultdict

from ..storage import loose
from . import case_operations, identities, job_key, job_store, retention, topology
from .common import Problem, canonical, checked, sync
from .repository import versions

OPERATIONS = {
    *("snapshots", "discard-snapshots", "remove-inputs"),
    *("annotation-sets", "remove-annotation-sets"),
}
# Saved findings that open their snapshot again.
SAVED = ("baselines", "correlations", "evidence-exports", "observations")
# How many of the discarded snapshots a workspace remembers. A document cannot name more than 4,096,
# and one that follows a recorder makes that many in some days.
REMEMBERED = 1000
# So many names of a label set are enough to know it.
SHOWN = 5
_DIGEST = re.compile(rb"[0-9a-f]{64}")


def _captures(paths):
    return sum(path.parent.name == "work" for path in paths)


def holders(repo, state):
    """Why each snapshot must stay."""
    held = {pin: [] for pin in state["snapshots"]}
    # Without inputs nothing goes on from it. That is the way out if all of them are damaged.
    if state["current_snapshot"] and state["inputs"]:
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
    return sum(loose(path).bytes for path in paths)


def _look(repo, state):
    """The directories of each version, and the report on each damaged one."""
    places, damage = {}, repo.damaged(state)
    for version in versions(state):
        try:
            places[version] = {path for path in repo.places(version) if path.is_dir()}
        except (Problem, OSError):
            places[version] = set()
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
        inputs = job_store.envelope_inputs(directory)
        if inputs is None:
            continue
        if not any(_opens(*source, inputs) for source in kept[inputs["header_sha256"]]):
            evicted += store.evict(directory.name)["outcome"] == "evicted"
    return evicted


def remove_all(path):
    """Remove a directory, or what has taken its place."""
    if path.is_symlink() or not path.is_dir():
        path.unlink(missing_ok=True)
    else:
        shutil.rmtree(path)


def discard(repo, state, chosen):
    held = holders(repo, state)
    for pin in chosen:
        if checked(pin) not in state["snapshots"]:
            raise Problem("snapshot_missing", pin, "list_snapshots")
        if held[pin]:
            raise Problem("snapshot_in_use", pin, "keep_snapshot", held_by=held[pin])
    before = loose(repo.path).bytes
    left = {}
    if state["current_snapshot"] in chosen:
        # Nobody knows them without its record. Then it does not go.
        left = dict(settings=repo.settings(state))
        state |= dict(left, current_snapshot=None)
    for pin in chosen:
        del state["snapshots"][pin]
    if chosen:
        gone = state.get("discarded", {}) | dict.fromkeys(chosen, state["revision"] + 1)
        # The sort keeps the order of those with the same revision, the last of which are newest.
        state["discarded"] = dict(sorted(gone.items(), key=lambda row: row[1])[-REMEMBERED:])
    # Refuse before anything has changed. One that is damaged can go if nothing else needs it.
    repo.reachable(state)
    for pin in state["snapshots"]:
        repo.record("snapshots", pin)
    unused = repo.unused(state)
    names, freed, unclear = identities.settle(repo, state)
    if chosen or names is not None:
        # From here on nothing opens them. A later run finishes an interrupted cleanup.
        repo.commit(state, names)
    for path in unused:
        remove_all(path)
    # A store that only older snapshots need gives up what came after them.
    unfinished, _, _ = repo.rewind(state)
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
        freed_bytes=before - loose(repo.path).bytes,
        **left,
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


def annotation_sets(repo, state):
    """Each label set of the workspace with what uses it. Those that nothing uses can go."""
    snapshots, cases, unclear = Counter(), defaultdict(list), []
    for pin in state["snapshots"]:
        snapshots[repo.record("snapshots", pin)["analysis"]["annotation_revision"]] += 1
    for name, snapshot in case_operations.snapshots_of(repo):
        if snapshot is None:
            unclear.append(dict(kind="damaged_case", file=name))
            continue
        # That of another workspace can have the same number.
        revision, made = topology.pinned(snapshot)
        cases[revision, canonical(made)].append(name)
    following = None if state["current_snapshot"] else repo.settings(state)["annotation_revision"]
    rows = []
    for path in (repo.path / "annotations").glob("*.json"):
        revision = path.stem
        if not topology.NUMBER.fullmatch(revision):
            continue  # Somebody else put it there.
        doc, damage = topology.usable(repo, revision)
        held = [dict(kind="case", file=name) for name in _citing(cases, revision, doc)]
        held += unclear
        if snapshots[revision]:
            held.append(dict(kind="snapshots", count=snapshots[revision]))
        if revision == following:
            held.append(dict(kind="next_snapshot"))
        names = doc or dict.fromkeys(topology.KINDS, ())
        rows.append(
            dict(
                revision=revision,
                bytes=path.stat().st_size,
                damaged=damage is not None,
                **{kind: len(names[kind]) for kind in topology.KINDS},
                names=[item["name"] for kind in topology.KINDS for item in names[kind]][:SHOWN],
                held_by=held,
            )
        )
    return sorted(rows, key=lambda row: int(row["revision"]))


def _citing(cases, revision, doc):
    """The cases with this set. Of a damaged one only the number tells."""
    for (number, made), names in cases.items():
        if number == revision and (doc is None or made == canonical(topology.binding(doc))):
            yield from names


def remove_annotation_sets(repo, state, chosen):
    """Remove label sets that nothing uses. The digests stay, so no later set gets the number of an
    earlier one."""
    sets = {row["revision"]: row for row in annotation_sets(repo, state)}
    for revision in chosen:
        if revision not in sets:
            raise Problem("annotation_set_missing", revision, "list_annotation_sets")
        if held := sets[revision]["held_by"]:
            raise Problem("annotation_set_in_use", revision, "keep_annotation_set", held_by=held)
    for revision in chosen:
        remove_all(topology.revision_path(repo, revision))
    if chosen:
        sync(repo.path / "annotations")
    return dict(removed=chosen, freed_bytes=sum(sets[revision]["bytes"] for revision in chosen))


def operate(workspace, op, request):
    repo = workspace.repo
    state = repo.load()
    if op in ("snapshots", "annotation-sets"):
        if request:
            raise Problem("invalid_request", op, "check_request")
        if op == "snapshots":
            return listing(repo, state)
        return dict(annotation_sets=annotation_sets(repo, state))
    field, action, check = {
        "discard-snapshots": ("snapshots", discard, checked),
        "remove-inputs": ("inputs", remove, checked),
        "remove-annotation-sets": ("revisions", remove_annotation_sets, topology.numbered),
    }[op]
    chosen = request[field]
    if (
        request.keys() != {field}
        or not isinstance(chosen, list)
        or len(set(map(check, chosen))) != len(chosen)
    ):
        raise Problem("invalid_request", op, "check_request")
    return action(repo, state, chosen)
