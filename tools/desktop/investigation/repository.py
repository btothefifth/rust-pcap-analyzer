"""The current pointer is the only mutable record. A single capture has a directory of its
own that never changes. All versions of one rotation share a store that only grows."""

import hashlib
import itertools
import os
import shutil
import time
import uuid
from collections import Counter, namedtuple
from contextlib import contextmanager, suppress
from functools import partial
from pathlib import Path

from tools.evidence.common import InvalidEvidence

from ..resources import publish_state
from ..storage import MAX_ENTRIES, census
from . import health, identities, rotation, service_ports, snapshots, views
from . import ingest as producers
from .common import (
    HEX,
    MAX_BYTES,
    MAX_DATASETS,
    MAX_DOC,
    MAX_MEMBERS,
    MAX_SOURCE,
    MIB,
    Problem,
    canonical,
    check_cancel,
    checked,
    digest,
    incoming,
    opened,
    patience,
    read,
    seal,
    sync,
)

SCHEMA = "pcap-evidence.workspace-manifest.v1"


# So many of the last snapshots and of the last labels can tell what a damaged record said.
RECALLED = 16


def _once(rows):
    """Each of these once, in their order."""
    return list({canonical(row): row for row in rows}.values())


def initial():
    return dict(
        schema=SCHEMA, profile="offline", revision=0, inputs={}, snapshots={}, current_snapshot=None
    )


def stored(manifest):
    """The form on disk. A new snapshot of a growing rotation has another version of one input,
    so each names only what differs from the one before it."""
    before, rows = {}, []
    for pin, inputs in manifest["snapshots"].items():
        changed = {key: version for key, version in inputs.items() if before.get(key) != version}
        removed = sorted(before.keys() - inputs.keys())
        rows.append(dict(snapshot=pin, changed=changed, removed=removed))
        before = inputs
    named = dict(identities_revision=manifest["revision"]) if "identities" in manifest else {}
    return dict(manifest, snapshots=rows, **named)


def _unpack(packed):
    before, found = {}, {}
    for row in packed["snapshots"]:
        found[row["snapshot"]] = before = before | row["changed"]
        for key in row["removed"]:
            del before[key]
    state = dict(packed, snapshots=found)
    # An older program copies the citation into its own states, and leaves the record as it is.
    if state.pop("identities_revision", None) != state["revision"]:
        state.pop("identities", None)
    return state


def state_name(manifest):
    """What the file of a state is called."""
    return digest(stored(manifest))


def derived():
    """The programs that make further views of a snapshot."""
    from . import quality, timeline, topology_graph, transaction_rows

    return dict(
        transaction=transaction_rows.identity(),
        quality=quality.identity(),
        topology=topology_graph.identity(),
        timeline=timeline.identity(),
    )


def _live_binding(datasets):
    # The same native index can be pinned before and after a verified directory import.
    observations = {digest(d["entry"]): d["live"] for d in datasets if "live" in d}
    if observations:
        return dict(schema_version=1, builder_sha256=digest(["live.v1", observations]))
    return None


def _searched(datasets):
    """The search index that these inputs share. A damaged input may not tell."""
    known = [d["projection"] for d in datasets if d and d.get("projection")]
    found = [snapshots.search_identity(projection) for projection in known]
    if any(one != found[0] for one in found):
        raise Problem("projection_mismatch", "session_search", "rebuild")
    return found[0] if found else None


def _composed(entries, analysis, projection, views, annotations, live):
    from . import topology

    snapshot = snapshots.build(entries, analysis, projection, derived=views)
    if annotations:
        snapshot["projections"]["derived"]["annotations"] = topology.binding(annotations)
    if live:
        snapshot["projections"]["derived"]["live"] = live
    return snapshot


def versions(manifest, dropped=()):
    """Every input version a snapshot or the next refresh depends on."""
    found = set(manifest["inputs"].values())
    for pin, inputs in manifest["snapshots"].items():
        if pin not in dropped:
            found.update(inputs.values())
    return sorted(found)


def _named(path, key, artifact):
    """Read a record that is named by its digest."""
    try:
        found = read(path)
    except Problem:
        raise
    except ValueError:
        found = None  # Cut short or overwritten.
    if found is None or digest(found) != key:
        raise Problem("identity_mismatch", artifact, "restore_dependency")
    return found


def _bind(snapshot, cited, known):
    """Find the entry of a snapshot for each input that it has. `known` has those that a record of
    the input tells. For the others the snapshot itself does, as far as a name can be told."""
    left = Counter(map(digest, snapshot["inputs"]))
    left.subtract(map(digest, known.values()))
    lost = cited.keys() - known.keys()
    if min(left.values(), default=0) < 0 or left.total() != len(lost):
        raise Problem("snapshot_mismatch", "inputs", "reopen_under_snapshot")
    rest = [entry for entry in snapshot["inputs"] if left[digest(entry)]]
    found = {health.lone_key(entry): entry for entry in rest}
    if len(lost) == 1:
        found = dict.fromkeys(lost, rest[0])
    return known | {key: found[key] for key in lost & found.keys()}


class Repository:
    def __init__(self, root):
        self.path = Path(root) / "investigation"
        self.pointer = self.path / "current"
        self.before_publish = lambda: None
        self._opened = None
        self._examined = None
        # What no program may follow, as the operation found it when it began.
        self.unsafe = {}
        # When a complaint about an input was looked into and all its files were sound.
        self.trusted = {}
        # What stops the reading of a large file. Whoever can be cancelled sets it.
        self.check = lambda: None
        self._read = None
        # All of them hold facts about files that no longer change.
        self._steps = {}
        self._hashes = {}
        self._names = None, {}
        # The records of the versions, as long as the system reports them as untouched.
        self._described = {}

    @contextmanager
    def held(self):
        """Check the files of a snapshot once in one operation, however often it is opened."""
        previous = self._opened, self._examined
        self._opened, self._examined, self._read = {}, {}, None
        try:
            yield
        finally:
            self._opened, self._examined = previous

    def may_read(self, size):
        """Whether this operation reads one more unchecked capture, of so many bytes."""
        if self._read is not None and self._read + size > health.READ:
            return False
        self._read = (self._read or 0) + size
        return True

    def prepare(self):
        for name in ("manifests", "identities", "datasets", "snapshots", "work"):
            (self.path / name).mkdir(parents=True, exist_ok=True)

    def record(self, kind, key):
        try:
            return _named(self.path / kind / checked(key), key, kind)
        except Problem as error:
            error.details.setdefault("record", f"{kind}/{key}")
            raise

    def load(self):
        return self.published() or self._first()

    def published(self):
        """What the pointer selects. None before the first commit."""
        while True:
            key = self._selected()
            if key is None:
                return None
            try:
                return self._state(key)
            except Problem:
                # Another thread that follows a recorder may have published twice since.
                if self._selected() == key:
                    raise

    def _state(self, key):
        return _unpack(self.record("manifests", key))

    def _selected(self):
        try:
            self.pointer.stat()
        except FileNotFoundError:
            return None
        try:
            return read(self.pointer, 65536)["manifest"]
        except Problem:
            raise
        except (ValueError, KeyError, TypeError):
            raise Problem("identity_mismatch", "current", "restore_dependency") from None

    def _sealed(self, folder):
        return sorted(p.name for p in (self.path / folder).glob("*") if HEX.fullmatch(p.name))

    def _first(self):
        """The state of a workspace without a pointer. It is empty, or the first commit ended
        just before it published the pointer.

        A later state means that the pointer is lost. To call that workspace empty would let
        the next cleanup take every capture in it for a leftover."""
        found = {name: self._state(name) for name in self._sealed("manifests")}
        # A commit that failed took its new input away again.
        whole = {
            name: manifest
            for name, manifest in found.items()
            if all((self.path / "datasets" / version).is_dir() for version in versions(manifest))
        }
        later = any(manifest["revision"] > 1 for manifest in found.values())
        orphans = not found and self._sealed("snapshots") and self._sealed("datasets")
        if later or len(whole) > 1 or orphans:
            last = max((manifest["revision"] for manifest in whole.values()), default=0)
            raise Problem(
                "missing_manifest",
                "current",
                "restore_dependency",
                newest=[name for name, m in whole.items() if m["revision"] == last],
            )
        return next(iter(whole.values()), None) or initial()

    def finish(self, manifest):
        """Publish a first state that a killed process had sealed."""
        if manifest["revision"] and not self.pointer.exists():
            publish_state(self.pointer, dict(manifest=state_name(manifest)))

    def identities(self, manifest):
        """The bytes behind each object name in use. A workspace from before this record gets it
        with its next import, from all that is kept. So does one that an older program changed."""
        key = manifest.get("identities")
        if key is None:
            return identities.gather(self, manifest)
        if self._names[0] != key:
            try:
                names = identities.unpack(self.record("identities", key))
            except (Problem, ValueError, KeyError, TypeError) as error:
                names = self._gathered(manifest, key, error)
            self._names = key, names
        return self._names[1]

    def _gathered(self, manifest, key, error):
        """Make the damaged record of names again, if what is kept gives exactly the same one."""
        from . import renewal

        names = identities.gather(self, manifest)
        packed = identities.pack(names)
        if digest(packed) != key:
            raise error  # Some of the names were only in the record.
        path = self.path / "identities" / key
        if os.path.lexists(path):
            set_aside(self, path)
        path.parent.mkdir(exist_ok=True)
        seal(path, packed)
        renewal.note(self, renewal.NAMES, "content_changed")
        return names

    def commit(self, manifest, names=None):
        """Publish a state, and with it the names in use if they are given."""
        before, cited = self._selected(), manifest.get("identities")
        if names is not None:
            packed = identities.pack(names)
            key = manifest["identities"] = digest(packed)
            path = self.path / "identities" / key
            if not path.is_file():
                path.parent.mkdir(exist_ok=True)
                seal(path, packed)
            self._names = key, names
        manifest["revision"] += 1
        packed = stored(manifest)
        key = digest(packed)
        seal(self.path / "manifests" / key, packed)
        self.before_publish()
        publish_state(self.pointer, dict(manifest=key))
        # Each state names every snapshot, so only the last two are worth their space.
        for folder, kept in (
            ("manifests", (before, key)),
            ("identities", (cited, manifest.get("identities"))),
        ):
            for name in self._sealed(folder):
                if name not in kept:
                    with suppress(OSError):
                        (self.path / folder / name).unlink()

    def described(self, version):
        path = self.path / "datasets" / checked(version) / "descriptor.json"
        if path.parent.is_symlink():
            raise Problem("identity_mismatch", "descriptor", "restore_dependency")
        now = None
        with suppress(FileNotFoundError):
            now = rotation.numbers(path.lstat())
        known, data = self._described.get(version, (None, None))
        if now is None or known != now:
            data = _named(path, version, "descriptor")
            if "step" in data and data["schema"] != rotation.VERSION:
                raise Problem("unknown_record", "descriptor", "update_program")
            self._described[version] = now, data
        return dict(data, directory=self.path / "work" / checked(data["generation"]))

    def examined(self, key, version):
        """A version of an input and the report on its health. See `health.examine`."""
        if self._examined is None:
            return health.examine(self, key, version)
        if version not in self._examined:
            self._examined[version] = key, health.examine(self, key, version)
        return self._examined[version][1]

    def changed(self):
        """Look again at files that were repaired or found damaged in this operation."""
        self.news = True
        for known in (self._opened, self._examined):
            if known is not None:
                known.clear()

    def dataset(self, version):
        data = self.described(version)
        return rotation.expand(data, self._steps) if "step" in data else data

    def file_hash(self, path, info=None):
        """Hash a stored file once for as long as the system reports it as untouched. `info` is
        what the system says of it, if the caller has asked. Then the path may be a plain name,
        because a long recording has thousands of files and a `Path` for each takes time.

        The workspace has one owner, and its files are not written again. A backup reads
        everything afresh."""
        now = rotation.numbers(path.stat() if info is None else info)
        found = self._hashes.get(os.fspath(path))
        if found is None or found[0] != now:
            return self.hashed(Path(path))
        return found[1]

    def hashed(self, path, check=lambda: None):
        """Hash a stored file whatever is known of it."""
        now = rotation.signature(path)
        if len(self._hashes) >= MAX_ENTRIES:
            self._hashes.clear()
        found = self._hashes[os.fspath(path)] = now, file_hash(path, check)
        return found[1]

    def places(self, version):
        """The directories an input version needs. Two versions share one copy of the captures
        when a recording was imported as a file first and as a verified recording later."""
        directory = self.described(version)["directory"]
        if not directory.is_dir():
            raise Problem("snapshot_dependency_missing", version, "restore_dependency")
        return {self.path / "datasets" / version, directory}

    def unused(self, manifest):
        """The input directories nothing in this state needs. A damaged version refuses the
        answer, because then nobody can tell which directory belongs to it."""
        needed = set().union(*(self.places(version) for version in versions(manifest)))
        return [
            path
            for folder in ("datasets", "work")
            if (self.path / folder).is_dir()
            for path in sorted((self.path / folder).iterdir())
            if path not in needed
        ]

    def latest(self, manifest, key):
        """The newest version of an input that this state still needs, also after the input
        was removed. None if there is none."""
        if key in manifest["inputs"]:
            return manifest["inputs"][key]
        kept = {inputs[key] for inputs in manifest["snapshots"].values() if key in inputs}

        def age(version):
            data = self.described(version)
            return data.get("step", 0), len(data.get("objects", ())), "live" in data, version

        return max(kept, key=age, default=None)

    def newest(self, manifest, key):
        """The record of that version, if it can go on. None if there is none."""
        try:
            version = self.latest(manifest, key)
        except (Problem, OSError):
            rows = [row for row in self.damaged(manifest).values() if row["input"] == key]
            raise health.refusal(rows) from None
        if version is None:
            return None
        data, report = self.examined(key, version)
        if report["state"] != health.INTACT:
            raise health.refusal([report])
        return data

    def lineages(self, found):
        """The versions in each store of a rotation, the newest first."""
        steps = {}
        for version in found:
            data = self.described(version)
            if "step" in data:
                steps.setdefault(data["generation"], []).append((data["step"], version))
        return [[version for _, version in sorted(rows, reverse=True)] for rows in steps.values()]

    def stores(self, manifest):
        """The newest version in each store of a rotation."""
        return [self.dataset(newest) for newest, *_ in self.lineages(versions(manifest))]

    def unfinished(self, manifest):
        """The files and directories that no published state names."""
        found = self.unused(manifest)
        for data in self.stores(manifest):
            found += rotation.leftovers(data)
        return found

    def rewind(self, manifest):
        """Remove what unfinished imports added to the stores of rotations. Return the number
        of imports and of files, and the size."""
        # Look at every store first, so that nothing goes while one of them is damaged.
        extra = [(data, rotation.leftovers(data)) for data in self.stores(manifest)]
        found = [rotation.rewind(*each) for each in extra]
        return sum(n > 0 for n, _ in found), sum(n for n, _ in found), sum(b for _, b in found)

    def publish_snapshot(self, manifest, snapshot, inputs, *, chosen=(), lost=()):
        """Make a new or earlier snapshot current. The caller holds the workspace. `chosen` names
        the settings that somebody chose for it, and `lost` has those that it cannot have."""
        key = digest(snapshot)
        rows = [
            row for row in _once([*self.left_out(manifest), *lost]) if row["setting"] not in chosen
        ]
        said = manifest.pop("settings_left_out", [])
        settings = manifest.pop("settings", None)  # It has its own.
        if rows:
            manifest["settings_left_out"] = rows
        new = manifest["current_snapshot"] != key
        if new:
            seal(self.path / "snapshots" / key, snapshot)
            manifest["snapshots"][key] = inputs.copy()
            manifest["current_snapshot"] = key
            manifest.get("discarded", {}).pop(key, None)
        self.open_snapshot(manifest, key, partial=True)
        if new or settings is not None or rows != said:
            self.commit(manifest)
        return key

    def left_out(self, manifest):
        """What somebody chose and the workspace goes on without, until somebody chooses again. An
        earlier version leaves the settings of a discarded snapshot in the state, beside a later
        snapshot of its own, which counts."""
        rows = manifest.get("settings_left_out", [])
        if manifest["current_snapshot"] and (before := manifest.get("settings")):
            now = self.settings(manifest)
            rows = rows + [
                dict(setting=name, value=value, why="superseded")
                for name, value in before.items()
                if value not in ([], "0") and value != now.get(name)
            ]
        return _once(rows)

    def without(self, result, manifest):
        """An answer that says so."""
        rows = self.left_out(manifest)
        return dict(result, settings_left_out=rows) if rows else result

    def open_snapshot(self, manifest, key, *, partial=False):
        """A snapshot and its inputs by name. If one of them is damaged, that is refused, unless
        the caller takes a `partial` answer: then it is in `damaged` of the inputs instead, and
        the caller says so in whatever it makes of the others."""
        if revision := manifest.get("discarded", {}).get(checked(key)):
            raise Problem("snapshot_discarded", key, "choose_snapshot", revision=revision)
        if key not in manifest["snapshots"]:
            raise Problem("snapshot_dependency_missing", "snapshot", "restore_dependency")
        opened = {} if self._opened is None else self._opened
        if key not in opened:
            opened[key] = self._open(manifest, key)
        snapshot, inputs = opened[key]
        if inputs.damaged and not partial:
            raise health.refusal(inputs.missed())
        return snapshot, inputs.copy()

    def _open(self, manifest, key):
        snapshot = self.record("snapshots", key)
        cited = manifest["snapshots"][key]
        ports = service_ports.member(snapshot["analysis"].get("ports"))
        found = {name: self.examined(name, version) for name, version in cited.items()}
        inputs, records = health.Inputs(), {}
        for name, (data, report) in found.items():
            if data is not None:
                records[name] = data
            if report["state"] == health.INTACT:
                inputs[name] = data | ports
                rotation.declare(data)
                if report["unchecked"]:
                    inputs.unchecked[name] = health.brief(report)
            else:
                inputs.damaged[name] = report
        entries = _bind(snapshot, cited, {name: data["entry"] for name, data in records.items()})
        for name in cited.keys() - records.keys():
            point = entries[name]["capture_point"] if name in entries else None
            inputs.damaged[name] = dict(inputs.damaged[name], capture_point=point)
        live = snapshot["projections"]["derived"].get("live")
        if len(records) == len(cited) and live != _live_binding(records.values()):
            raise Problem("snapshot_mismatch", "live", "reopen_under_snapshot")
        return snapshot, inputs

    def health(self, manifest, inputs=None):
        """A report on each of these inputs, or on those of the workspace. One whose record is
        damaged gets its capture point from the last snapshot that had it."""
        rows = []
        for key, version in sorted((manifest["inputs"] if inputs is None else inputs).items()):
            rows.append(self._reported(manifest, key, version))
        return rows

    def _reported(self, manifest, key, version):
        data, report = self.examined(key, version)
        if data is None and (entry := self.cited(manifest, key, version)):
            return dict(report, capture_point=entry["capture_point"])
        return report

    def suspect(self, asked, complaint, always=False):
        """Read the files again of the inputs that this operation has opened, or of those of them
        that it was `asked` for. Return the reports on those that are damaged. If all of them were
        sound, the same complaint is not looked into again for some time, unless it is `always` or
        the programs have marked a capture. They refuse such a one without a look at its bytes."""
        rows, now = {}, time.monotonic()
        self.trusted = {k: at for k, at in self.trusted.items() if now - at < health.TRUSTED}
        for key, (data, report) in list((self._examined or {}).values()):
            if data is None or report["state"] != health.INTACT:
                continue
            trusted = (data["generation"], complaint) in self.trusted
            if always or not trusted or health.marks(data):
                rows[key] = data
        if rows.keys() & asked:
            rows = {key: rows[key] for key in rows.keys() & asked}
        found = []
        for key, data in rows.items():
            if wrong := health.inspect(self, data):
                found.append(health.summed(key, data, wrong))
            else:
                self.trusted[data["generation"], complaint] = time.monotonic()
        if found:
            self.changed()
        return found

    def doubt(self, asked, complaint):
        """Refuse the work on inputs whose files contradict themselves. If that is new, the
        operation begins again and does without them, or with files that came back."""
        if found := self.suspect(asked, complaint):
            raise health.refusal(found)
        if self.news:
            raise Problem("source_quarantined", "input", "retry")

    def cited(self, manifest, key, version):
        """The entry of a version of an input, from its record or from a snapshot that has it.
        None if nothing tells it."""
        with suppress(Problem, OSError):
            return self.described(version)["entry"]
        for pin, inputs in reversed(manifest["snapshots"].items()):
            if inputs.get(key) != version:
                continue
            known = {}
            for name, other in inputs.items():
                with suppress(Problem, OSError):
                    known[name] = self.described(other)["entry"]
            with suppress(Problem, OSError):
                return _bind(self.record("snapshots", pin), inputs, known).get(key)
        return None

    def citable(self, manifest):
        """The inputs that the next snapshot can have. One without a record that no snapshot had
        yet cannot be named in it."""
        return {
            key: version
            for key, version in manifest["inputs"].items()
            if self.cited(manifest, key, version)
        }

    def reachable(self, manifest):
        """Refuse whatever deletes, unless every input that a state needs is sound. Only then it
        is sure what belongs to nobody."""
        if damaged := self.damaged(manifest):
            rows = {}
            for report in damaged.values():
                rows.setdefault(report["input"], report)
            raise health.refusal([*rows.values()])

    def damaged(self, manifest):
        """A report on each version that is not sound. Of a rotation the newest one tells, because
        an earlier one needs only files that this one needs too."""
        keys = {
            version: key
            for inputs in (*manifest["snapshots"].values(), manifest["inputs"])
            for key, version in inputs.items()
        }
        damaged, whole = {}, []
        for version, key in keys.items():
            try:
                self.described(version)
                whole.append(version)
            except (Problem, OSError):
                damaged[version] = self._reported(manifest, key, version)
        grown = self.lineages(whole)
        for versions in [*grown, *([one] for one in set(whole).difference(*grown))]:
            for version in versions:
                _, report = self.examined(keys[version], version)
                if report["state"] == health.INTACT:
                    break
                damaged[version] = report
        return damaged

    def _live(self, manifest, previous, records):
        """What a new snapshot says of verified recordings. An input without a record may be one,
        and then only the snapshot before tells."""
        now = _live_binding(d for d in records.values() if d)
        lost = [key for key, data in records.items() if data is None]
        if not lost or not previous or "live" not in previous["projections"]["derived"]:
            return now
        cited = manifest["snapshots"][manifest["current_snapshot"]]
        same = [records[k] for k, v in cited.items() if manifest["inputs"].get(k) == v]
        before = previous["projections"]["derived"]["live"]
        known = _live_binding(d for d in same if d)
        if len(same) == len(cited) and known == before:
            return now
        if len(same) == len(cited) and known == now:
            return before
        raise health.refusal([self._reported(manifest, k, manifest["inputs"][k]) for k in lost])

    def settings(self, manifest):
        """What people chose for the workspace: its register maps, its labels, and where the devices
        listen. The current snapshot says it, or the state if the last snapshot was discarded."""
        if current := manifest["current_snapshot"]:
            made = self.record("snapshots", current)["analysis"]
            return {
                name: made[name]
                for name in ("maps", "annotation_revision", "ports")
                if name in made
            }
        return manifest.get("settings", dict(maps=[], annotation_revision="0"))

    def ports(self, manifest):
        """Where the devices of the workspace listen."""
        return service_ports.of(self.settings(manifest))

    def recall(self, manifest, pin, executables, profile):
        """Make the damaged record of a snapshot again, if what is kept gives exactly this one.
        Return whether it did. Its digest decides that, so nothing here is guessed."""
        from . import topology

        cited = manifest["snapshots"][pin]
        data = [self.examined(key, version)[0] for key, version in cited.items()]
        if None in data:
            return False
        projection, live = _searched(data), _live_binding(data)
        entries = [d["entry"] for d in data]
        programs, chosen = [(executables, digest(profile), derived())], [([], None)]
        for other in list(manifest["snapshots"])[-RECALLED:]:
            with suppress(Problem, OSError):
                record = self.record("snapshots", other)
                made, views = record["analysis"], record["projections"]["derived"]
                views = {k: v for k, v in views.items() if k not in ("annotations", "live")}
                programs.append((made["executables"], made["profile_sha256"], views))
                chosen.append((made["maps"], made.get("ports")))
        names = sorted((self.path / "annotations").glob("*.json"), key=lambda p: (len(p.name), p))
        documents = [None]
        for path in names[-RECALLED:]:
            with suppress(Problem, OSError, ValueError):
                documents.append(topology.revised(self, path.stem))
        for (roles, how, views), (maps, ports), notes in itertools.product(
            *(_once(rows) for rows in (programs, chosen, documents))
        ):
            self.check()
            revision = notes["revision"] if notes else "0"
            analysis = snapshots.analysis(roles, how, maps, revision, ports)
            found = _composed(entries, analysis, projection, views, notes, live)
            if digest(found) == pin:
                path = self.path / "snapshots" / pin
                if os.path.lexists(path):
                    set_aside(self, path)
                seal(path, found)
                return True
        return False

    def refresh(self, manifest, native, profile, maps=None, ports=()):
        if not manifest["inputs"]:
            raise Problem("no_inputs", "workspace", "import_capture")
        from . import topology

        inputs = self.citable(manifest)
        data = [self.examined(key, version)[0] for key, version in inputs.items()]
        entries = [self.cited(manifest, key, version) for key, version in inputs.items()]
        previous, chosen = None, self.settings(manifest)
        if current := manifest["current_snapshot"]:
            previous = self.record("snapshots", current)
        revision, lost = chosen["annotation_revision"], []
        # Lost or damaged names stop only who asks for them.
        made = topology.pinned(previous) if previous else (revision,)
        annotations, why = topology.usable(self, *made)
        if why:
            lost.append(dict(setting="annotation_revision", value=revision, why=why))
        given = dict(maps=maps is not None, ports=ports != ())
        if ports == ():
            ports = service_ports.of(chosen)
        if maps is None:
            # Only who decodes with it needs the file, and is told if it is damaged.
            maps = chosen["maps"]
        analysis = snapshots.analysis(
            snapshots.executable_hashes(native.paths),
            digest(profile),
            maps,
            annotation_revision=annotations["revision"] if annotations else "0",
            ports=ports,
        )
        # A damaged input does not say it, but the snapshot before does.
        projection = _searched(data)
        if not projection and previous and any(entry["header_sha256"] for entry in entries):
            projection = previous["projections"]["session_search"]
        live = self._live(manifest, previous, dict(zip(inputs, data, strict=True)))
        snapshot = _composed(entries, analysis, projection, derived(), annotations, live)
        named = {name for name, one in given.items() if one}
        key = self.publish_snapshot(manifest, snapshot, inputs, chosen=named, lost=lost)
        found = self.without(dict(snapshot=key, **snapshot), manifest)
        return health.told(found, health.sorted_out(self.health(manifest)))


def file_hash(path, check=lambda: None):
    sha = hashlib.sha256()
    with opened(path) as stream:
        while chunk := stream.read(MIB):
            check()
            sha.update(chunk)
    return sha.hexdigest()


def inspect_file(path, flag, destination=None, *, maximum=MAX_SOURCE):
    sha = hashlib.sha256()
    length = 0
    with opened(path) as src:
        while chunk := src.read(65536):
            check_cancel(flag)
            length += len(chunk)
            if length > maximum:
                raise Problem("import_bytes", "source", "reduce_input", limit=maximum)
            sha.update(chunk)
            if destination:
                destination.write(chunk)
    return length, sha.hexdigest()


def _live_receipt(directory, flag):
    from tools.product import live

    for artifact in ("receipt.json", "capture.pcapng", "events.ndjson"):
        path = directory / artifact
        if not path.is_file():
            raise Problem("incomplete_live_recording", artifact, "supply_recording")
        if artifact == "capture.pcapng" and path.stat().st_size > MAX_BYTES:
            raise Problem("import_bytes", "source", "reduce_input", limit=MAX_BYTES)
        if artifact == "events.ndjson" and path.stat().st_size > MAX_DOC:
            raise Problem("document_bytes", artifact, "reduce_input", limit=MAX_DOC)
    try:
        return live.verify(
            directory,
            max_source_bytes=MAX_BYTES,
            max_output_bytes=MAX_DOC,
            check_cancel=lambda: check_cancel(flag),
        )
    except InvalidEvidence as exc:
        raise Problem("invalid_live_recording", "recording", "check_recording") from exc


Work = namedtuple("Work", "added again moved files")


def size(repo, root, request, maximum):
    """How much an import has to do: the bytes it adds, those it indexes again and those it
    copies once from the earlier layout, and the number of files that get an index.
    `collect` checks everything else about the files."""
    path = incoming(root, request.get("path"))
    files = {0: path / "capture.pcapng" if path.is_dir() else path}
    stored = {}
    moved = 0
    if path.suffix.lower() == ".json" and path.is_file():
        declaration = read(path, 1 << 20)
        data = repo.newest(repo.load(), rotation.key(declaration["header"]))
        if data is not None:
            stored = {
                row["member"]: row["bytes"]
                for row in data["objects"]
                if row["status"] == "committed"
            }
            moved = 0 if "step" in data else census(data["directory"]).bytes
        members = range(1, len(declaration["members"]) + 1)
        files = {n: path.parent / f"{n}.pcap" for n in members if n not in stored}
    new = {n: p.stat().st_size for n, p in files.items() if p.is_file()}
    added = sum(new.values())
    if added > maximum:
        raise Problem("import_bytes", "source", "reduce_input", limit=maximum)
    # A late file changes how each file after it goes on.
    again = [size for n, size in stored.items() if new and n > min(new)]
    return Work(added, sum(again), moved, len(new) + len(again))


# `figures` has the counts of new files, which a rotation keeps with them.
Collected = namedtuple(
    "Collected", "key declaration objects files receipt seen figures", defaults=[None]
)


def collect(root, request, flag, maximum=MAX_SOURCE, imported=lambda key: ([], {})):
    """Identify the files of an import. `files` holds the ones that are not stored yet.

    An earlier file of a rotation is read again only if it changed since its import. The
    recorder may also have removed it. The workspace keeps its own copy."""
    name = request.get("path")
    path = incoming(root, name)
    recording = path.is_dir()
    if not recording and not path.is_file():
        raise Problem("capture_missing", "source", "supply_member")
    declared = not recording and path.suffix.lower() == ".json"
    declaration = read(path, 1 << 20) if declared else None
    receipt = None
    point = request.get("capture_point")
    gaps = request.get("gaps", [])
    if not isinstance(gaps, list) or any(type(i) is not int for i in gaps):
        raise Problem("invalid_request", "gaps", "check_request")
    if declared:
        if point is not None or not isinstance(declaration, dict):
            raise Problem("invalid_request", "declaration", "check_request")
        header = declaration["header"]
        key = rotation.key(header)
        members = declaration["members"]
        if not 1 <= len(members) <= MAX_MEMBERS or set(gaps) - set(range(1, len(members) + 1)):
            raise Problem("chain_members", "declaration", "check_request")
    else:
        if gaps or (point is not None and (not isinstance(point, str) or not point)):
            raise Problem("invalid_request", "capture_point", "check_request")
        if recording:
            receipt = _live_receipt(path, flag)
            # Use the same immutable object as an explicit import of the sealed file.
            name += "/capture.pcapng"
            path = path / "capture.pcapng"
        obj = dict(store="local", key=name, version="v1")
        key = digest([obj, point])
        members = [dict(sequence=0, object=obj)]
    stored, seen = imported(key) if declared else ([], {})
    now = {}
    files = {}
    objects = []
    total = 0
    for n, m in enumerate(members, int(declared)):
        if type(m["sequence"]) is not int or n != m["sequence"]:
            raise Problem("chain_sequence", "member", "replace_member", member=n)
        src = path.parent / f"{n}.pcap" if declared else path
        old = stored[n - 1] if n <= len(stored) and declared else None
        if old and (old["status"], old["object"]) != ("committed", m["object"]):
            old = None
        if (
            old
            and n not in gaps
            and (not src.exists() or rotation.unchanged(src, seen.get(str(n))))
        ):
            objects.append(old)
            if src.exists():
                now[str(n)] = seen[str(n)]
            continue
        if n in gaps:
            if src.exists():
                raise Problem("member_present", "member", "check_request", member=n)
            length, sha = 0, None
        else:
            if not src.is_file():
                raise Problem(
                    "chain_member_missing", "member", "supply_member", member=n, chain=key
                )
            with src.held() as file:
                before = rotation.signature(file)
                if receipt is None:
                    length, sha = inspect_file(file, flag, maximum=maximum)
                else:
                    # Staging hashes the bytes as it copies them and compares both fields.
                    length, sha = int(receipt["source_bytes"]), receipt["source_sha256"]
                if rotation.signature(file) == before:
                    now[str(n)] = before
            if old is None or old["sha256"] != sha:
                total += length
                if total > maximum:
                    raise Problem("import_bytes", "source", "reduce_input", limit=maximum)
                files[n] = src
        objects.append(
            dict(
                member=n,
                object=m["object"],
                bytes=length,
                sha256=sha,
                status="committed" if sha else "gap",
            )
        )
    return Collected(key, declaration, objects, files, receipt, now)


def _check(manifest, repo, found):
    """One object name means the same bytes in all that is kept. Return the stored version and
    the names with those of this import."""
    previous = repo.newest(manifest, found.key)
    names = repo.identities(manifest).copy()
    live = None if found.receipt is None else digest(found.receipt)
    for row in found.objects:
        if row["sha256"] and (
            field := identities.add(names, row["object"], row["sha256"], row["bytes"], live)
        ):
            raise Problem(
                "source_mismatch", "member", "replace_member", member=row["member"], field=field
            )
    if found.declaration:
        for m, row in zip(found.declaration["members"], found.objects, strict=True):
            expected = m.get("expected_sha256")
            if row["sha256"] and expected not in (None, row["sha256"]):
                raise Problem(
                    "source_mismatch",
                    "member",
                    "replace_member",
                    field="source_sha256",
                    member=row["member"],
                )
    return previous, names


def _clear(repo, manifest, directory):
    """Make room for an import that was started before and never published."""
    if not directory.exists():
        return
    if repo.damaged(manifest):
        # Its name says that it belongs to this import alone. But nothing is deleted while an
        # input is damaged.
        set_aside(repo, directory)
        return
    unused = repo.unused(manifest)
    if directory not in unused:
        raise Problem("interrupted_generation", "generation", "inspect_workspace")
    for path in unused:
        shutil.rmtree(path)


def set_aside(repo, path):
    """Move something out of the way that nobody can use, for whoever wants to look at it. A copy
    of the workspace could not take a link, so instead of one there is a file that says where it
    led."""
    folder = repo.path / "quarantine"
    folder.mkdir(exist_ok=True)
    aside = folder / f"{path.name}-{uuid.uuid4().hex}"
    if path.is_symlink():
        with aside.with_name(aside.name + ".link").open("xb") as out:
            out.write(os.fsencode(os.readlink(path)) + b"\n")
            out.flush()
            os.fsync(out.fileno())
        path.unlink()
    else:
        os.rename(path, aside)
    sync(folder)
    sync(path.parent)


def ingest_capture(repo, manifest, found, point, native, call):
    """Build the directory of a single capture. It never changes after that."""
    generation = digest([found.key, digest(None), found.objects, None])
    directory = repo.path / "work" / generation
    _clear(repo, manifest, directory)
    directory.mkdir()
    undo = partial(shutil.rmtree, directory)
    try:
        sources = directory / "sources"
        sources.mkdir()
        row = found.objects[0]
        with (sources / "0.pcap").open("xb") as out:
            if inspect_file(found.files[0], native.flag, out) != (row["bytes"], row["sha256"]):
                raise Problem("source_mismatch", "member", "replace_member", member=0)
            out.flush()
            os.fsync(out.fileno())
        sync(sources)
        native.check_space()
        data = producers.single(call, directory, found.objects, point)
        files = census(directory / "ledger").files
        data.update(
            declaration=digest(None),
            dependencies={p.relative_to(directory).as_posix(): file_hash(p) for p in files},
            generation=generation,
        )
        sync(directory)
        sync(directory.parent)
    except BaseException:
        undo()
        raise
    return data, undo


def ingest_rotation(repo, manifest, found, previous, native, call):
    """Add to the store that all versions of the rotation share."""
    directory = rotation.place(repo, found.key)
    if previous and "step" in previous:
        undo = partial(rotation.rewind, previous)
        if (extra := rotation.leftovers(previous)) and repo.damaged(manifest):
            for path in extra:
                set_aside(repo, path)
            rotation.forget(previous)
        else:
            undo(extra)
    else:
        undo = partial(shutil.rmtree, directory)
        _clear(repo, manifest, directory)
    try:
        data = rotation.extend(repo, found, previous, native, call)
    except BaseException:
        if directory.exists():
            undo()
        raise
    return data, undo


def ingest(repo, manifest, root, request, native, maximum=MAX_SOURCE):
    found = collect(root, request, native.flag, maximum, partial(rotation.imported, repo, manifest))
    return add(repo, manifest, found, native, request.get("capture_point"))


def add(repo, manifest, found, native, point=None):
    """Import what was collected and publish it."""
    key = found.key
    previous, names = _check(manifest, repo, found)
    if key not in manifest["inputs"] and len(manifest["inputs"]) >= MAX_DATASETS:
        raise Problem("input_limit", "workspace", "remove_inputs", limit=MAX_DATASETS)
    if previous:
        if len(previous["objects"]) > len(found.objects):
            raise Problem("chain_sequence", "member", "replace_member")
        if previous["objects"] == found.objects and previous["declaration"] == digest(
            found.declaration
        ):
            for row in found.objects:
                source = previous["directory"] / "sources" / f"{row['member']}.pcap"
                if row["sha256"] and repo.file_hash(source) != row["sha256"]:
                    raise Problem("source_mismatch", "stored_source", "restore_dependency")
            if found.receipt is not None and "live" not in previous:
                # Upgrade a file-only import by sealing a new descriptor for the same bytes.
                data = {k: v for k, v in previous.items() if k != "directory"}
                return _publish(repo, manifest, key, data, found.receipt, native.flag, names=names)
            if "step" in previous:
                rotation.remember(repo, key, found.seen)
                if not views.staged(native, previous):
                    views.rebuild(native, previous)
            returns = key not in manifest["inputs"]
            if returns:
                manifest["inputs"][key] = repo.latest(manifest, key)
                repo.commit(manifest, names)
            return dict(input=key, changed=returns, revision=manifest["revision"])
    total = sum(row["bytes"] for row in found.objects)
    call = producers.counted(partial(native, seconds=patience(total, len(found.objects))))
    if found.declaration is None:
        data, undo = ingest_capture(repo, manifest, found, point, native, call)
    else:
        data, undo = ingest_rotation(repo, manifest, found, previous, native, call)
    result = _publish(repo, manifest, key, data, found.receipt, native.flag, undo, names)
    health.imported(repo, repo.dataset(manifest["inputs"][key]), previous)
    if found.declaration is not None:
        rotation.remember(repo, key, found.seen)
    return result


def _publish(repo, manifest, key, data, receipt, flag, undo=None, names=None):
    retained = False
    location = None
    try:
        if receipt is not None:
            # live.verify checked the final statistics against section 0, interface 0.
            # Keep the checked values without copying filters or rereading the marker.
            stats = receipt["statistics"]
            reported = any(v is not None for k, v in stats.items() if k.startswith("isb_"))
            data["live"] = dict(
                receipt_sha256=digest(receipt),
                last_event_sha256=receipt["last_event_sha256"],
                provider=receipt["provider"],
                section=0,
                interface=0,
                statistics=stats,
                counter_status="reported" if reported else "unavailable",
                lossless_capture_established=False,
            )
        version = digest(data)
        target = repo.path / "datasets" / version
        try:
            target.mkdir()
        except FileExistsError:
            # A previous upgrade may have sealed this descriptor before interruption.
            # Verify its identity, but never take ownership of a preexisting directory.
            if undo is not None and "step" not in data or target.is_symlink():
                raise
            repo.dataset(version)
            # A prior writer may have flushed the bytes but not synced the file.
            with (target / "descriptor.json").open("r+b") as descriptor:
                os.fsync(descriptor.fileno())
            sync(target)
        else:
            location = target
            seal(location / "descriptor.json", data)
        sync(target.parent)
        check_cancel(flag)
        manifest["inputs"][key] = version
        # Even a failed commit may have replaced the pointer. Keep both artifacts
        # unless we can read back a manifest that does not use them.
        retained = True
        try:
            repo.commit(manifest, names)
        finally:
            retained = (repo.published() or initial())["inputs"].get(key) == version
        return dict(input=key, changed=True, revision=manifest["revision"])
    finally:
        if not retained:
            if undo is not None:
                undo()
            if location is not None and location.exists():
                shutil.rmtree(location)
