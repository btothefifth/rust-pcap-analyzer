"""Check every stored record of an idle workspace against the digest that names it.

Each capture, index, map, label set, saved finding and pinned result is read once. The
report lists every damaged or missing item, so one run is enough to know what to restore.
"""

import itertools
import random
import time
from contextlib import suppress
from pathlib import Path

from . import (
    case_operations,
    case_reader,
    case_writer,
    casefile,
    health,
    identities,
    plan_store,
    replay,
    retention,
    rotation,
    topology,
    transaction_store,
    views,
)
from .archive import MAX_PACKAGE
from .common import HEX, RESULT_PEAK, Problem, check_cancel, confined, digest, read
from .repository import file_hash, versions

MANIFEST = "analysis-manifest.json"
NAMED = 50
# How many results of searches are compared with their evidence, and for how long at most.
ROWS, ROW_SECONDS = 8, 30
# Why evidence cannot be made now, whatever the rows say: other programs, no space or no time.
_UNABLE = (
    "pinned_executable_missing",
    "pinned_executable_mismatch",
    "workspace_disk_budget",
    "workspace_io",
    "transient_io",
    "native_timeout",
    "job_time_budget",
)
# The same for the divisions of long connections, which need all their packets.
PLANS, PLAN_SECONDS = 4, 30
# Kept or rebuilt for convenience. Nothing cites them.
UNCITED = {"session-views", "replay-work", "quarantine", "recorders", health.FOLDER, health.STAGE}


def datasets(repo, state):
    for version in versions(state):
        yield repo.dataset(version)


def objects(data):
    for item in data["objects"]:
        if item["status"] == "committed":
            yield item, data["directory"] / "sources" / f"{item['member']}.pcap"


class _Audit:
    def __init__(self, repo, check=lambda: None):
        self.repo = repo
        self.check = check
        self.hashes = {}
        self.damage = {}
        self.cases = {}
        # The label sets and register maps that a snapshot has. Damage of others stops nobody.
        self.needed = set()
        # Cases of an earlier version. Nothing in them is damaged, but this one cannot check more.
        self.older = 0
        self.results = {}
        # What to note of the captures in each directory. See `health.note`.
        self.captures = {}

    def name(self, path):
        return path.relative_to(self.repo.path).as_posix()

    def report(self, name, code, **details):
        self.damage.setdefault(name, dict(item=name, error=code, **details))

    def matches(self, path, expected, **details):
        if path not in self.hashes:
            self.check()
            try:
                present = path.is_file() and not path.is_symlink()
                self.hashes[path] = file_hash(path) if present else None
            except OSError:
                self.hashes[path] = None
                self.report(self.name(path), "unreadable", **details)
        if self.hashes[path] == expected:
            return True
        missing = self.hashes[path] is None
        self.report(self.name(path), "missing" if missing else "changed", **details)
        return False

    def run(self, name, action, *args):
        """Name the item when a reader refuses it, and carry on with the others."""
        try:
            return action(*args)
        except Problem as error:
            self.report(name, error.code, **error.details)
        except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError):
            self.report(name, "unreadable")
        return None

    def inputs(self, state):
        seen = set()
        for version in versions(state):
            data = self.run(f"datasets/{version}", self.repo.dataset, version)
            if data is None:
                continue
            # A version of a rotation can have more of its files than another one.
            kept = self.captures.setdefault(data["generation"], (data, {}, {}, {}))
            _, stored, sound, damaged = kept
            for item, path in objects(data):
                stored[item["member"]] = item
                known = None
                with suppress(OSError):
                    known = path.is_file() and rotation.signature(path)
                if self.matches(path, item["sha256"]):
                    sound[item["member"]] = known
                elif known and self.hashes[path]:
                    damaged[item["member"]] = known, "content_changed"
            # The versions of a rotation share their files. Look at each once.
            files = {(data["directory"], *item) for item in data["dependencies"].items()}
            for directory, name, sha in sorted(files - seen):
                self.matches(confined(directory, name), sha)
            seen |= files

    def items(self, *, needed=True):
        """What is damaged of all that a snapshot, a case or a pin needs, or what of the rest."""
        return [
            self.damage[name]
            for name in sorted(self.damage)
            if (name in self.needed or not name.startswith(("annotations/", "maps/"))) == needed
        ]

    def names(self, state):
        """The record of names has to say the same as all that is kept."""
        key = state.get("identities")
        known = identities.unpack(self.repo.record("identities", key)) if key else {}
        if self.items():
            return  # What is damaged cannot be compared.
        for name, row in identities.gather(self.repo, state, known).items():
            old = known.get(name, {})
            if key and old | row != old:
                raise Problem(
                    "identity_mismatch", "identities", "discard_snapshots", object=row["object"]
                )

    def snapshot(self, state, pin):
        # The files of a damaged input are in the list already.
        snapshot, _ = self.repo.open_snapshot(state, pin, partial=True)
        name = f"annotations/{snapshot['analysis']['annotation_revision']}.json"
        self.needed.add(name)
        self.run(name, topology.load, self.repo, snapshot)
        for sha in sorted({item["sha256"] for item in snapshot["analysis"]["maps"]}):
            self.needed.add(f"maps/{sha}")
            self.run(f"maps/{sha}", replay.model, self.repo, snapshot)

    def records(self):
        """Files whose name is their digest, or the digest of their other fields."""
        for pattern in ("*/*", "replay-jobs/*/*", "retention/checks/*"):
            for path in sorted(self.repo.path.glob(pattern)):
                folder = path.relative_to(self.repo.path).parts[0]
                stem = path.name.partition(".")[0]
                if folder in UNCITED or not HEX.fullmatch(stem) or path.is_symlink():
                    continue  # The start of the operation has reported each link.
                if folder == "results":
                    self.results[stem] = self.run(self.name(path), self.result, path)
                elif not path.is_file():
                    continue
                elif folder == "cases":
                    self.cases[stem] = self.run(self.name(path), self.case, path, stem)
                elif self.run(self.name(path), file_hash, path) not in (None, stem):
                    self.run(self.name(path), self.self_named, path, stem)

    def case(self, path, identity):
        raw = case_writer._file(path, MAX_PACKAGE)
        _, manifest, _ = casefile.stored(raw, identity)
        try:
            case_reader.verify(raw, identity)
        except Problem as error:
            if error.code != "case_older_format":
                raise
            self.older += 1
        return {row["sha256"] for row in manifest["inventory"]}

    def self_named(self, path, identity):
        doc = read(path)
        for key in [key for key, value in doc.items() if value == identity]:
            if digest({k: v for k, v in doc.items() if k != key}) == identity:
                return
        raise Problem("identity_mismatch", path.name, "restore_dependency")

    def result(self, path):
        """Return the digest of an intact replay result."""
        doc = read(path / MANIFEST)
        anchor = self.repo.path / "replay-jobs" / path.name / "analysis-sha256"
        if anchor.is_file() and read(anchor) != dict(sha256=digest(doc)):
            raise Problem("identity_mismatch", MANIFEST, "restore_dependency")
        intact = [
            self.matches(confined(path, item["path"]), item["sha256"]) for item in doc["files"]
        ]
        return digest(doc) if all(intact) else None

    def pin(self, pin_id, event):
        """Every dependency an active pin names must still be here."""
        snapshot, holder = event["snapshot_sha256"], event["holder"]
        available = {("snapshot", snapshot): snapshot}
        for kind, key, sha, path in case_operations.dependencies(self.repo, snapshot):
            if self.matches(path, sha, pin=pin_id):
                available[kind, key] = sha
        included = ()
        if holder["kind"] == "case_revision":
            case = holder["sha256"]
            included = self.cases.get(case)
            if included is None:
                self.report(f"cases/{case}.zip", "missing", pin=pin_id)
                return
            available["case_revision", case] = case
        for row in event["dependencies"]:
            kind, key, sha = row["kind"], row["key"], row["sha256"]
            if kind == "replay_result" and key != sha:
                if self.results.get(key) != sha:
                    self.report(f"results/{key}", "missing", pin=pin_id)
            elif available.get((kind, key)) != sha and not (key == sha and key in included):
                self.report(f"{kind}/{key}", "missing", pin=pin_id)


def _rows(workspace, audit, state):
    """Decode some of what the searches keep again, with evidence, and compare both. Return how
    many connections, or parts of long ones, that were, and how many of the chosen ones could not
    be decoded now. They are others each time."""
    pin = state["current_snapshot"]
    if not pin or max(workspace.short(RESULT_PEAK, 64)) > 0:
        return 0, 0
    service = replay.Replay(workspace, read_only=True)
    end, compared, skipped = time.monotonic() + ROW_SECONDS, 0, 0
    with workspace.reserve(RESULT_PEAK, 64):
        for job in audit.run(transaction_store.NAME, service.some, pin, ROWS) or ():
            if time.monotonic() > end:
                break
            try:
                service.reopen(job)
            except Problem as error:
                check_cancel(workspace.native.flag)
                if error.code == "reproduction_mismatch":
                    audit.report(f"{transaction_store.NAME}/{job['key']}", error.code)
                elif error.code == "invalid_projection":
                    audit.report(transaction_store.NAME, error.code)
                elif error.code in _UNABLE:
                    # That says nothing about the rows.
                    skipped += 1
                    continue
                else:
                    # The packets do not bear out the evidence, or it cannot be made at all.
                    audit.report(f"{transaction_store.NAME}/{job['key']}", error.code)
            compared += 1
    return compared, skipped


def _plans(workspace, audit, state):
    """Divide some long connections again from their first packet, and compare that with what
    went on from file to file. Return how many that were, and how many could not be divided now."""
    pin = state["current_snapshot"]
    if not pin or max(workspace.short(RESULT_PEAK, 1024)) > 0:
        return 0, 0
    _, inputs = workspace.repo.open_snapshot(state, pin, partial=True)
    inputs = random.sample(list(inputs.values()), len(inputs))
    end, compared, skipped = time.monotonic() + PLAN_SECONDS, 0, 0
    with workspace.reserve(RESULT_PEAK, 1024), workspace.native.until(end):
        stored = ((data, name) for data in inputs for name in workspace.parts.stored(data))
        for data, session in itertools.islice(stored, PLANS):
            if time.monotonic() > end:
                break
            try:
                if not workspace.parts.same(data, session):
                    raise Problem("reproduction_mismatch", session, "inspect_worker")
            except Problem as error:
                check_cancel(workspace.native.flag)
                if error.code in _UNABLE:
                    # That says nothing about the plan. It can take longer than there is time.
                    skipped += 1
                    continue
                audit.report(f"{plan_store.NAME}/{session}", error.code)
            compared += 1
    return compared, skipped


def examine(repo, state):
    """List each stored item that is missing, changed or unreadable, and apart from these the
    label sets and register maps among them that no snapshot has. Empty means intact."""
    audit = _Audit(repo)
    return _run(audit, state), audit.items(needed=False)


def damage(repo, state=None):
    return examine(repo, repo.load() if state is None else state)[0]


def operate(workspace, request):
    """Read everything again, whatever was checked before, and report on it."""
    if request:
        raise Problem("invalid_request", "verify-workspace", "check_request")
    repo = workspace.repo
    audit = _Audit(repo, repo.check)
    state = repo.load()
    if (repo.path / "replay-jobs").is_dir():
        records = replay.Replay(workspace).jobs
        for directory in sorted((repo.path / "replay-jobs").iterdir()):
            if HEX.fullmatch(directory.name):
                repo.check()
                records.mend(directory.name)
    found = _run(audit, state)
    for data, stored, sound, damaged in audit.captures.values():
        health.note(repo, dict(data, objects=[*stored.values()]), sound, damaged)
    if "identities" not in state:
        # Such a workspace is from before the record. A backup does without it.
        audit.run("identities", audit.names, state)
        found = audit.items()
    compared = skipped = divided = undivided = 0
    if not found:
        # Only what can be made again, so a backup does without this.
        compared, skipped = _rows(workspace, audit, state)
        divided, undivided = _plans(workspace, audit, state)
        found = audit.items()
        for data in repo.stores(state):
            if not views.staged(workspace.native, data):
                name = audit.name(rotation.chain_file(data).parent)
                found.append(dict(item=name, error="projection_pending"))
    present = [path for path, sha in audit.hashes.items() if sha is not None]
    return dict(
        intact=not found,
        files=len(present),
        bytes=sum(path.stat().st_size for path in present),
        damaged=len(found),
        items=found[:NAMED],
        unused_damaged=audit.items(needed=False)[:NAMED],
        older_cases=audit.older,
        rows_compared=compared,
        rows_skipped=skipped,
        plans_compared=divided,
        plans_skipped=undivided,
    )


def _run(audit, state):
    repo = audit.repo
    for path, kind in repo.unsafe.items():
        name = audit.name(Path(path))
        audit.needed.add(name)  # No backup copies such an entry.
        audit.report(name, kind.replace(" ", "_"))
    audit.inputs(state)
    audit.records()
    if "identities" in state:
        audit.run(f"identities/{state['identities']}", audit.names, state)
    for pin in state["snapshots"]:
        audit.run(f"snapshots/{pin}", audit.snapshot, state, pin)
    if not state["current_snapshot"]:
        # The next snapshot takes these.
        chosen = repo.settings(state)
        revision = chosen["annotation_revision"]
        audit.run(f"annotations/{revision}.json", topology.revised, repo, revision)
        for row in chosen["maps"]:
            audit.matches(repo.path / "maps" / row["sha256"], row["sha256"])
    for path in sorted((repo.path / "annotations").glob("*.json")):
        # Also those that no snapshot has any more.
        if audit.name(path) not in audit.needed:
            audit.run(audit.name(path), topology.revised, repo, path.stem)
    for pin_id, event in audit.run("retention", retention.active, repo.path) or []:
        audit.run(f"retention/{pin_id}", audit.pin, pin_id, event)
    return audit.items()
