"""Create-only replay results. A workspace owns all parent directories."""

import hashlib
import os
import shutil
import uuid
from pathlib import Path

from ..resources import publish_state
from ..storage import census
from . import retention
from .common import (
    HEX,
    Problem,
    canonical,
    checked,
    digest,
    document_limit,
    read,
    read_sealed,
    seal,
    sync,
)

SCHEMA = "pcap-evidence.analysis-manifest.v1"
MANIFEST = "analysis-manifest.json"
ENDED = {"complete", "failed", "cancelled"}
EXPORT = "export/manifest.json"
FILES = frozenset((EXPORT, "export/session.pcapng", "replay.json", "bundles.json"))
KINDS = {
    "informational": ("member_boundary", "sequence_gap"),
    "pairing-limiting": ("midstream_start",),
    "reconstruction-limiting": (
        "chain_gap",
        "time_reversal",
        "cut_by_budget",
        "session_link",
        "fragment_unassigned",
        "ambiguous_excluded",
    ),
}


def _require(condition):
    if not condition:
        raise Problem("malformed_output", "analysis", "check_worker")


def _coverage(rows):
    _require(isinstance(rows, list))
    for row in rows:
        _require(
            row.keys()
            == {"session", "scope_sha256", "member", "frame", "reason", "kind", "missing_bytes"}
        )
        checked(row["session"])
        checked(row["scope_sha256"])
        _require(type(row["member"]) is int and 0 <= row["member"] < 2**32)
        frame = int(row["frame"])
        _require(0 <= frame < 2**64 and str(frame) == row["frame"])
        _require(row["reason"] in KINDS[row["kind"]])
        expected = "unknown" if row["kind"] == "reconstruction-limiting" else None
        _require(row["missing_bytes"] == expected)


def _inventory(directory, *, sealed, durable=True, absent=frozenset()):
    """Only known paths are hashed, never a pathname taken from a manifest."""
    _require(not directory.is_symlink() and directory.is_dir())
    tree = census(directory, max_entries=8)
    names = {p.relative_to(directory).as_posix() for p in tree.files}
    _require(tree.entries == len(names) + 1)
    if sealed:
        names.remove(MANIFEST)
    _require(names - {"map.json"} == FILES - absent)
    rows = []
    for name in sorted(names):
        path = directory / name
        size = tree.files[path]
        _require(0 < size <= document_limit(name))
        with path.open("rb" if sealed else "r+b") as stream:
            sha = hashlib.file_digest(stream, "sha256").hexdigest()
            if durable and not sealed:
                os.fsync(stream.fileno())
        rows.append(dict(path=name, bytes=size, sha256=sha))
    return rows


def _manifest(directory, key, details, *, sealed):
    files = _inventory(directory, sealed=sealed)
    sha = next(row["sha256"] for row in files if row["path"] == EXPORT)
    _require(sha == details["export_manifest_sha256"])
    boundaries = details["boundaries"]
    _coverage(boundaries)
    if not sealed:
        export = read(directory / EXPORT)
        replay = read_sealed(directory / "replay.json")
        _require(export["boundaries"] == boundaries == replay["applied_boundaries"])
        _require(replay["manifest_sha256"] == sha)
    return dict(
        schema=SCHEMA, key=key, export_manifest_sha256=sha, boundaries=boundaries, files=files
    )


def foretold(stage, job, made):
    """The manifest that a result would have. Its export is there. A program `made` the other
    files in memory, and says how large they are and which digests they have."""
    sizes = {}
    for row in made:
        _require(row.keys() == {"path", "bytes", "sha256"} and type(row["bytes"]) is int)
        _require(0 < row["bytes"] <= document_limit(row["path"]))
        checked(row["sha256"])
        sizes[row["path"]] = row
    _require(sizes.keys() == {"replay.json", "bundles.json"} and len(made) == 2)
    files = _inventory(stage, sealed=False, durable=False, absent=sizes.keys())
    boundaries = read(stage / EXPORT)["boundaries"]
    _coverage(boundaries)
    manifest = dict(
        schema=SCHEMA,
        key=job["key"],
        export_manifest_sha256=next(row["sha256"] for row in files if row["path"] == EXPORT),
        boundaries=boundaries,
        files=sorted([*files, *made], key=lambda row: row["path"]),
    )
    budget(manifest_size(manifest), job)
    return manifest


def manifest_size(manifest):
    return len(canonical(manifest)) + sum(row["bytes"] for row in manifest["files"])


def budget(size, job):
    if size > job["limits"]["max_bytes"]:
        raise Problem("job_byte_budget", "result", "raise_budget")


def finish(stage, job, details):
    """Validate worker output, then seal the deterministic manifest last. A helper has done so
    in its own process. Then only the bytes have to be those that it validated."""
    done = (stage / MANIFEST).exists()
    manifest = _manifest(stage, job["key"], details, sealed=done)
    budget(manifest_size(manifest), job)
    if done:
        _require((stage / MANIFEST).read_bytes() == canonical(manifest))
    else:
        sync(stage / "export")
        seal(stage / MANIFEST, manifest)
    return manifest


def repeatable(directory, executables):
    """Whether the installed programs are those that made the result of a job. If its records do
    not say so, nobody can tell."""
    try:
        for path in directory.glob("*.json"):
            if HEX.fullmatch(path.stem):
                return read(path)["inputs"]["executables"].items() <= executables.items()
    except (OSError, ValueError, KeyError, TypeError, AttributeError, Problem):
        pass
    return False


class Store:
    def __init__(self, root, *, read_only=False):
        self.read_only = read_only
        self.root = Path(root)
        if self.root.is_symlink() or not self.root.is_dir():
            raise Problem("path_outside_root", "workspace", "inspect_workspace")
        self.jobs = self.root / "replay-jobs"
        self.results = self.root / "results"
        self.work = self.root / "replay-work"
        self.quarantine = self.root / "quarantine"
        for path in (self.jobs, self.work, self.results, self.quarantine):
            if path.is_symlink():
                raise Problem("path_outside_root", path.name, "inspect_workspace")
            if not read_only:
                path.mkdir(exist_ok=True)
        if not read_only:
            sync(self.root)

    def directory(self, key):
        directory = self.jobs / checked(key)
        if directory.is_symlink():
            raise Problem("path_outside_root", "replay-job", "inspect_workspace")
        return directory

    def stage(self, key):
        return self.work / (checked(key) + "-" + uuid.uuid4().hex)

    def _anchor(self, key, manifest):
        # Keep the expected digest outside the expendable result. Eviction
        # cannot turn a later, different result into the same past finding.
        path = self.directory(key) / "analysis-sha256"
        expected = dict(sha256=digest(manifest))
        if path.exists():
            _require(read(path, 1024) == expected)
        else:
            _require(not self.read_only)
            publish_state(path, expected)

    def load(self, job):
        key = checked(job["key"])
        path = self.results / key
        if not path.exists() and not path.is_symlink():
            raise Problem("cache_entry_missing", key, "run_job")
        try:
            _require(path.is_dir() and not path.is_symlink())
            value = read(path / MANIFEST)
            expected = _manifest(path, key, value, sealed=True)
            raw = canonical(expected)
            _require((path / MANIFEST).read_bytes() == raw)
            state_path = self.directory(key) / "state.json"
            if state_path.exists():
                state = read(state_path, 65536)
                if state["state"] == "complete":
                    _require(state["manifest_sha256"] == digest(expected))
            self._anchor(key, expected)
        except (
            KeyError,
            TypeError,
            ValueError,
            OverflowError,
            AttributeError,
            FileNotFoundError,
        ) as exc:
            if self.read_only:
                raise Problem("cache_entry_corrupt", key, "run_job") from exc
            target = self.quarantine / (key + "-" + uuid.uuid4().hex)
            path.rename(target)
            sync(self.quarantine)
            sync(self.results)
            raise Problem("cache_entry_corrupt", key, "run_job") from exc
        # A smaller budget in a new request never invalidates a good result.
        budget(manifest_size(expected), job)
        return expected

    def publish(self, stage, job, manifest):
        key = checked(job["key"])
        if (self.results / key).exists():
            return self.load(job), False
        previous = self.directory(key) / "analysis-sha256"
        if previous.exists() and read(previous, 1024) != dict(sha256=digest(manifest)):
            raise Problem("reproduction_mismatch", key, "inspect_worker")
        try:
            stage.rename(self.results / key)
        except OSError:
            if not (self.results / key).exists():
                raise
            return self.load(job), False
        sync(self.results)
        sync(self.work)
        self._anchor(key, manifest)
        return manifest, True

    def evict(self, key):
        key = checked(key)
        decision = retention.guard(self.root, "replay_result", key)
        if decision["holders"]:
            return decision
        path = self.results / key
        if path.is_symlink():
            raise Problem("path_outside_root", key, "inspect_workspace")
        if not path.exists():
            return dict(outcome="absent", holders=[])
        trash = self.stage(key)
        path.rename(trash)
        sync(self.results)
        shutil.rmtree(trash)
        return dict(outcome="evicted", holders=[])

    def forget(self, key):
        """Drop a result and its record, unless somebody holds it. The rows made from it name its
        digest, so they stay in use without it."""
        if not self.evict(key)["holders"] and self._ended(key):
            shutil.rmtree(self.directory(key), ignore_errors=True)

    def _oldest(self, directory):
        """The entries without a holder, oldest first."""
        found = sorted((path.stat().st_mtime_ns, path.name) for path in directory.iterdir())
        kept = retention.decisions(self.root, [("replay_result", key) for _, key in found])
        for _, key in found:
            if not kept["replay_result", key]["holders"]:
                yield key

    def _ended(self, key):
        """Whether nobody waits for this job any more. One that was queued or interrupted can
        still be run or recovered. Of one with a damaged record nobody knows it."""
        path = self.directory(key) / "state.json"
        if not path.exists():
            return True
        try:
            return read(path, 65536)["state"] in ENDED
        except (Problem, ValueError, OSError, KeyError, TypeError):
            return False

    def reclaim(self, size, entries, executables, keep=(), *, dry=False):
        """Free bytes and files. Take the oldest results that can be made again, then the
        records of results that are gone. Without its record a result has to be made anew.
        Return whether all of them are enough. If not, or if this run is `dry`, take nothing.
        Never take what `keep` names."""
        old, records = {}, []
        for key in self._oldest(self.results):
            if size <= 0 and entries <= 0:
                break
            if key not in keep and repeatable(self.directory(key), executables):
                old[key] = tree = census(self.results / key)
                size -= tree.bytes
                entries -= tree.entries + 1
        if size > 0:
            return False
        for key in self._oldest(self.jobs) if entries > 0 else ():
            gone = key in old or not (self.results / key).exists()
            if key not in keep and gone and self._ended(key):
                records.append(key)
                entries -= census(self.directory(key)).entries + 1
                if entries <= 0:
                    break
        if entries > 0:
            return False
        if not dry:
            for key in old:
                self.evict(key)
            for key in records:
                shutil.rmtree(self.directory(key))
        return True
