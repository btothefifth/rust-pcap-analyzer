"""Create-only replay results. A workspace owns all parent directories."""

import hashlib
import os
import shutil
import uuid
from contextlib import suppress
from pathlib import Path
from types import SimpleNamespace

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
    keep_notes,
    kept_notes,
    read,
    read_sealed,
    seal,
    signed_notes,
    sync,
)

SCHEMA = "pcap-evidence.analysis-manifest.v1"
MANIFEST = "analysis-manifest.json"
ENDED = {"complete", "failed", "cancelled"}
STATES = {"queued", "running", "cancelling", "interrupted", *ENDED}
ATTEMPTS = 3
# The digest that a result had when it was made, and the same with a digest of its own. An earlier
# version knows only the first, and compares the whole file.
ANCHOR, COPY = "analysis-sha256", "analysis-noted"
# The digest that an earlier result had is in the state too, also while the job runs again.
_STATE = frozenset(
    (
        *("key", "state", "attempts", "envelope_sha256", "issues", "error"),
        *("manifest_sha256", "expected_sha256"),
    )
)
# These say that the packets were damaged. Once they are repaired, a new attempt can succeed.
DAMAGE = {
    *("source_mismatch", "source_quarantined", "member_missing", "invalid_index"),
    *("identity_mismatch", "snapshot_dependency_missing"),
}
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


def _manifest(directory, key, details, *, sealed, compared=False):
    files = _inventory(directory, sealed=sealed)
    sha = next(row["sha256"] for row in files if row["path"] == EXPORT)
    _require(sha == details["export_manifest_sha256"])
    boundaries = details["boundaries"]
    _coverage(boundaries)
    if compared or not sealed:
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
    inputs = envelope_inputs(directory)
    try:
        return inputs["executables"].items() <= executables.items()
    except (KeyError, TypeError, AttributeError):
        return False


def envelope_inputs(directory):
    """What a job was made from. Its envelopes differ only in their snapshot and limits. None if
    no one can be read."""
    for path in directory.glob("*.json"):
        with suppress(OSError, ValueError, KeyError, TypeError, Problem):
            if HEX.fullmatch(path.stem) and digest(found := read(path)) == path.stem:
                return found["inputs"]
    return None


def expected(state):
    return state and (state.get("manifest_sha256") or state.get("expected_sha256"))


def forget_failures(root):
    """Let the next search try again what failed because of damaged packets."""
    for path in (Path(root) / "replay-jobs").glob("*/state.json"):
        state = _noted(path)
        if state and state.get("state") == "failed" and state.get("error") in DAMAGE:
            path.unlink(missing_ok=True)


def _fits(state):
    """Whether this can be a state that an earlier version wrote, which gave it no digest."""
    shas = [state.get(name) for name in ("envelope_sha256", "manifest_sha256", "expected_sha256")]
    return (
        state.keys() <= _STATE
        and all(sha is None or HEX.fullmatch(str(sha)) for sha in shas)
        and isinstance(state.get("issues"), list)
        and all(isinstance(text, str) for text in [state.get("error") or "", *state["issues"]])
    )


def _noted(path):
    """The state of a job as far as its file can be believed, or None."""
    if state := kept_notes(path, earlier=_fits):
        return state
    # An earlier version goes on with a state of this one, and keeps the digest that is in it. What
    # it wrote is as good as a state without one. `mend` compares it with the other records.
    state, _ = signed_notes(path)
    with suppress(Problem, KeyError, TypeError, AttributeError):
        recipe = path.with_name(checked(state["envelope_sha256"]) + ".json")
        return state if _fits(state) and recipe.is_file() else None
    return None


def _copied(directory):
    """What the second record of the digest of a result says. It cannot be another word than the one
    that was written, so it counts more than the first."""
    found = kept_notes(directory / COPY)
    if found and found.get("key") == directory.name and HEX.fullmatch(str(found.get("result"))):
        return found["result"]
    return None


def _plain(directory):
    """What the first one says, which an earlier version wrote alone."""
    with suppress(OSError, ValueError, KeyError, TypeError, Problem):
        found = read(directory / ANCHOR, 1024)
        return checked(found["sha256"]) if len(found) == 1 else None
    return None


def _anchored(directory):
    """The digest that the result of a job had when it was made. None if nothing is noted of it."""
    there = [os.path.lexists(directory / name) for name in (ANCHOR, COPY)]
    if not any(there):
        return None
    sha = _plain(directory)
    if sha and (not there[1] or _copied(directory) == sha):
        return sha
    raise Problem("job_state_invalid", directory.name, "inspect_workspace")


def _write_anchor(directory, sha):
    keep_notes(directory / COPY, dict(key=directory.name, result=sha))
    publish_state(directory / ANCHOR, dict(sha256=sha))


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

    def state(self, key):
        """What is noted of a job. None if nothing is."""
        path = self.directory(key) / "state.json"
        if not os.path.lexists(path):
            return None
        state = _noted(path)
        if (
            state is None
            or state.get("key") != key
            or state.get("state") not in STATES
            or type(state.get("attempts")) is not int
            or not 0 <= state["attempts"] <= ATTEMPTS
            or not isinstance(state.get("issues"), list)
            or state["state"] == "complete"
            and not state.get("manifest_sha256")
        ):
            raise Problem("job_state_invalid", key, "inspect_workspace")
        return state

    def anchor(self, key):
        """The digest that a result had when it was made. It outlives the result, so no later and
        different one can take its place in a past finding."""
        return _anchored(self.directory(key))

    def expected(self, key):
        """The same, also if only the state of the job still tells it."""
        anchor, noted = self.anchor(key), expected(self.state(key))
        if anchor and noted and anchor != noted:
            raise Problem("job_state_invalid", key, "inspect_workspace")
        return anchor or noted

    def known(self, key):
        """Each digest that a readable record gives for the result. If there are two, one record
        is damaged, and the result itself tells which."""
        directory, noted = self.directory(key), None
        with suppress(Problem):
            noted = expected(self.state(key))
        copied = _copied(directory)
        found = {noted, copied or _plain(directory)}
        if found != {None} and not copied and not noted:
            found.add(self._told(key))
        return found - {None}

    def _told(self, key):
        """The digest of a result of which every file says the same as the others. It counts against
        a lone record of an earlier version, in which one digit can be another one."""
        path = self.results / key
        with suppress(OSError, ValueError, KeyError, TypeError, AttributeError, Problem):
            return digest(_manifest(path, key, read(path / MANIFEST), sealed=True, compared=True))
        return None

    def _anchor(self, key, manifest):
        from .repository import set_aside

        directory, sha = self.directory(key), digest(manifest)
        if self.read_only:
            _require(sha in self.known(key))
        elif (_plain(directory), _copied(directory)) != (sha, sha):
            for path in (directory / ANCHOR, directory / COPY):
                if path.is_dir():
                    set_aside(SimpleNamespace(path=self.root), path)
            _write_anchor(directory, sha)

    def mend(self, key):
        """Put away what is noted of a job and cannot be read, or is contradicted by something that
        is surely sound. The next result brings it back. Return whether there was anything."""
        from .repository import set_aside

        directory, bad, noted = self.directory(key), [], None
        if not directory.is_dir():
            if found := os.path.lexists(directory):
                set_aside(SimpleNamespace(path=self.root), directory)
            return found
        state, anchor, copy = (directory / name for name in ("state.json", ANCHOR, COPY))
        for path in directory.glob("*.json"):
            with suppress(OSError, ValueError, Problem):
                if not HEX.fullmatch(path.stem) or digest(read(path)) == path.stem:
                    continue
            if HEX.fullmatch(path.stem):
                bad.append(path)
        try:
            noted = expected(self.state(key))
        except Problem:
            bad.append(state)
        known = _copied(directory) or noted is None and self._told(key) or _plain(directory)
        if known and noted and known != noted:
            wrong = self._wrong(key, state, noted, anchor, known)
            known = None if anchor in wrong else known
            if state in wrong:
                noted = None
                bad.append(state)
        sha = known or noted
        there = {path: look(directory) for path, look in ((anchor, _plain), (copy, _copied))}
        there = {path: says for path, says in there.items() if os.path.lexists(path)}
        # An earlier version wrote only the first one.
        incomplete = [*there] == [copy]
        bad += [path for path, says in there.items() if says != sha]
        for path in bad:
            if os.path.lexists(path):
                set_aside(SimpleNamespace(path=self.root), path)
        if sha and (incomplete or anchor in bad or copy in bad):
            _write_anchor(directory, sha)
        return bool(bad) or incomplete

    def _wrong(self, key, state, noted, anchor, known):
        """Which of two records is wrong that name different results. Both have a digest of their
        own, unless an earlier version wrote them. Then the result can still tell."""
        if kept_notes(state):
            return [anchor]
        if _copied(state.parent):
            return [state]
        if (sha := self._told(key)) in (noted, known):
            return [anchor if sha == noted else state]
        return [state, anchor]

    def load(self, job):
        key = checked(job["key"])
        path = self.results / key
        if not path.exists() and not path.is_symlink():
            raise Problem("cache_entry_missing", key, "run_job")
        try:
            _require(path.is_dir() and not path.is_symlink())
            value = read(path / MANIFEST)
            found = _manifest(path, key, value, sealed=True)
            raw = canonical(found)
            _require((path / MANIFEST).read_bytes() == raw)
            known = self.known(key)
            _require(not known or digest(found) in known)
            self._anchor(key, found)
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
        budget(manifest_size(found), job)
        return found

    def publish(self, stage, job, manifest):
        key = checked(job["key"])
        if (self.results / key).exists():
            return self.load(job), False
        known = self.known(key)
        if known and digest(manifest) not in known:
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
        try:
            state = self.state(key)
        except Problem:
            return False
        return state is None or state["state"] in ENDED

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
