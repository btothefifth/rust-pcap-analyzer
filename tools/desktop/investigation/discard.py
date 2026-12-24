"""List what each snapshot keeps on disk, and discard the ones nothing depends on.

Every import of a growing rotation, refresh and label edit adds a snapshot, and each
snapshot keeps its own captures and indexes. Discarding is always an explicit choice.
"""

import re
import shutil

from ..storage import census
from . import job_key, job_store, retention
from .common import HEX, Problem, checked, digest, read, sync

OPERATIONS = {"snapshots", "discard-snapshots"}
# Saved findings that open their snapshot again.
SAVED = ("baselines", "correlations", "evidence-exports", "observations")
_DIGEST = re.compile(rb"[0-9a-f]{64}")


def _generations(repo):
    """Map each stored input version to its directories. Include interrupted imports."""
    found = {}
    staged = {path.name: path for path in (repo.path / "work").iterdir()}
    for path in (repo.path / "datasets").iterdir():
        found[path.name] = [path]
        if (path / "descriptor.json").is_file():
            generation = staged.pop(repo.dataset(path.name)["directory"].name, None)
            if generation is not None:
                found[path.name].append(generation)
    # A generation without a descriptor was never committed.
    found.update((name, [path]) for name, path in staged.items())
    return found


def _holders(repo, state):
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


def _needed(state, dropped=()):
    versions = set(state["inputs"].values())
    for pin, inputs in state["snapshots"].items():
        if pin not in dropped:
            versions.update(inputs.values())
    return versions


def _size(paths):
    return sum(census(path).bytes for path in paths)


def listing(repo, state):
    generations = _generations(repo)
    held = _holders(repo, state)
    sizes = {version: _size(paths) for version, paths in generations.items()}
    rows = []
    for pin in state["snapshots"]:
        only = _needed(state) - _needed(state, {pin})
        rows.append(
            dict(snapshot=pin, held_by=held[pin], only_here_bytes=sum(sizes[v] for v in only))
        )
    unused = generations.keys() - _needed(state)
    return dict(
        snapshots=rows,
        discarded=state.get("discarded", {}),
        interrupted=dict(generations=len(unused), bytes=sum(sizes[v] for v in unused)),
    )


def _source(job):
    """What a replay key holds besides the choice of a session."""
    chosen = {"session", "part", *job_key.FLAGS}
    return digest({k: v for k, v in job["inputs"].items() if k not in chosen})


def _evict(repo, state):
    """Drop replay results that only discarded snapshots could open."""
    store = job_store.Store(repo.path)
    kept = {
        _source(job_key.envelope(repo.record("snapshots", pin), repo.dataset(version), "0" * 64))
        for pin, inputs in state["snapshots"].items()
        for version in inputs.values()
    }
    evicted = 0
    for directory in sorted(store.jobs.iterdir()):
        # The envelopes of one key differ only in their snapshot and limits.
        path = next((p for p in directory.glob("*.json") if HEX.fullmatch(p.stem)), None)
        if path is not None and _source(read(path)) not in kept:
            evicted += store.evict(directory.name)["outcome"] == "evicted"
    return evicted


def discard(repo, state, chosen):
    held = _holders(repo, state)
    for pin in chosen:
        if checked(pin) not in state["snapshots"]:
            raise Problem("snapshot_missing", pin, "list_snapshots")
        if held[pin]:
            raise Problem("snapshot_in_use", pin, "keep_snapshot", held_by=held[pin])
    before = census(repo.path).bytes
    if chosen:
        for pin in chosen:
            del state["snapshots"][pin]
            state.setdefault("discarded", {})[pin] = state["revision"] + 1
        # From here on nothing opens them. A later run finishes an interrupted cleanup.
        repo.commit(state)
    needed = _needed(state)
    removed = 0
    for version, paths in _generations(repo).items():
        if version not in needed:
            # Remove the descriptor last, since it names the other directory.
            for path in reversed(paths):
                shutil.rmtree(path)
            removed += 1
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
        generations=removed,
        replay_results=evicted,
        freed_bytes=before - census(repo.path).bytes,
    )


def operate(workspace, op, request):
    repo = workspace.repo
    state = repo.load()
    if op == "snapshots":
        if request:
            raise Problem("invalid_request", op, "check_request")
        return listing(repo, state)
    chosen = request["snapshots"]
    if request.keys() != {"snapshots"} or len(set(chosen)) != len(chosen):
        raise Problem("invalid_request", op, "check_request")
    return discard(repo, state, chosen)
