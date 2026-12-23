"""Check every stored record of an idle workspace against the digest that names it.

Each capture, index, map, label set, saved finding and pinned result is read once. The
report lists every damaged or missing item, so one run is enough to know what to restore.
"""

from . import case_operations, case_reader, case_writer, casefile, replay, retention, topology
from .archive import MAX_PACKAGE
from .common import HEX, Problem, confined, digest, read
from .repository import file_hash

MANIFEST = "analysis-manifest.json"
# Kept or rebuilt for convenience. Nothing cites them.
UNCITED = {"session-views", "replay-work", "quarantine"}


def versions(state):
    """Every input version a snapshot or the next refresh depends on."""
    found = set(state["inputs"].values())
    for pinned in state["snapshots"].values():
        found.update(pinned.values())
    return sorted(found)


def datasets(repo, state):
    for version in versions(state):
        yield repo.dataset(version)


def objects(data):
    for item in data["objects"]:
        if item["status"] == "committed":
            yield item, data["directory"] / "sources" / f"{item['member']}.pcap"


class _Audit:
    def __init__(self, repo):
        self.repo = repo
        self.hashes = {}
        self.damage = {}
        self.cases = {}
        self.results = {}

    def name(self, path):
        return path.relative_to(self.repo.path).as_posix()

    def report(self, name, code, **details):
        self.damage.setdefault(name, dict(item=name, error=code, **details))

    def matches(self, path, expected, **details):
        if path not in self.hashes:
            present = path.is_file() and not path.is_symlink()
            self.hashes[path] = file_hash(path) if present else None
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
        for version in versions(state):
            data = self.run(f"datasets/{version}", self.repo.dataset, version)
            if data is None:
                continue
            for item, path in objects(data):
                self.matches(path, item["sha256"])
            for name, sha in data["dependencies"].items():
                self.matches(confined(data["directory"], name), sha)

    def snapshot(self, state, pin):
        snapshot, _ = self.repo.open_snapshot(state, pin)
        revision = snapshot["analysis"]["annotation_revision"]
        self.run(f"annotations/{revision}.json", topology.load, self.repo, snapshot)
        for sha in sorted({item["sha256"] for item in snapshot["analysis"]["maps"]}):
            self.run(f"maps/{sha}", replay.model, self.repo, snapshot)

    def records(self):
        """Files whose name is their digest, or the digest of their other fields."""
        for pattern in ("*/*", "replay-jobs/*/*", "retention/checks/*"):
            for path in sorted(self.repo.path.glob(pattern)):
                folder = path.relative_to(self.repo.path).parts[0]
                stem = path.name.partition(".")[0]
                if folder in UNCITED or not HEX.fullmatch(stem):
                    continue
                if folder == "results":
                    self.results[stem] = self.run(self.name(path), self.result, path)
                elif not path.is_file():
                    continue
                elif folder == "cases":
                    self.cases[stem] = self.run(self.name(path), self.case, path, stem)
                elif file_hash(path) != stem:
                    self.run(self.name(path), self.self_named, path, stem)

    def case(self, path, identity):
        raw = case_writer._file(path, MAX_PACKAGE)
        case_reader.verify(raw, identity)
        _, manifest, _ = casefile.unpack(raw, identity)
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


def damage(repo, state=None):
    """List each stored item that is missing, changed or unreadable. Empty means intact."""
    state = repo.load() if state is None else state
    audit = _Audit(repo)
    audit.inputs(state)
    audit.records()
    for pin in state["snapshots"]:
        audit.run(f"snapshots/{pin}", audit.snapshot, state, pin)
    for pin_id, event in audit.run("retention", retention.active, repo.path) or []:
        audit.run(f"retention/{pin_id}", audit.pin, pin_id, event)
    return [audit.damage[name] for name in sorted(audit.damage)]
