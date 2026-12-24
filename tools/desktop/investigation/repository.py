"""The current pointer is the only mutable record. Input generations are immutable."""

import hashlib
import os
import shutil
from contextlib import contextmanager
from functools import partial
from pathlib import Path

from tools.evidence.common import InvalidEvidence

from ..resources import publish_state
from ..storage import census
from . import snapshots
from .common import (
    HEX,
    MAX_BYTES,
    MAX_DATASETS,
    MAX_DOC,
    MAX_MEMBERS,
    MAX_SOURCE,
    MIB,
    Problem,
    check_cancel,
    checked,
    confined,
    digest,
    read,
    seal,
    sync,
)
from .ingest import index

SCHEMA = "pcap-evidence.workspace-manifest.v1"


def initial():
    return dict(
        schema=SCHEMA, profile="offline", revision=0, inputs={}, snapshots={}, current_snapshot=None
    )


def _live_binding(datasets):
    # The same native index can be pinned before and after a verified directory import.
    observations = {digest(d["entry"]): d["live"] for d in datasets if "live" in d}
    if observations:
        return dict(schema_version=1, builder_sha256=digest(["live.v1", observations]))
    return None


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


class Repository:
    def __init__(self, root):
        self.path = Path(root) / "investigation"
        self.pointer = self.path / "current"
        self.before_publish = lambda: None
        self._opened = None

    @contextmanager
    def held(self):
        """Check the files of a snapshot once in one operation, however often it is opened."""
        previous, self._opened = self._opened, {}
        try:
            yield
        finally:
            self._opened = previous

    def prepare(self):
        for name in ("manifests", "datasets", "snapshots", "work"):
            (self.path / name).mkdir(parents=True, exist_ok=True)

    def record(self, kind, key):
        return _named(self.path / kind / checked(key), key, kind)

    def load(self):
        return self.published() or self._first()

    def published(self):
        """What the pointer selects. None before the first commit."""
        try:
            self.pointer.stat()
        except FileNotFoundError:
            return None
        try:
            key = read(self.pointer, 65536)["manifest"]
        except Problem:
            raise
        except (ValueError, KeyError, TypeError):
            raise Problem("identity_mismatch", "current", "restore_dependency") from None
        return self.record("manifests", key)

    def _sealed(self, folder):
        return sorted(p.name for p in (self.path / folder).glob("*") if HEX.fullmatch(p.name))

    def _first(self):
        """The state of a workspace without a pointer. It is empty, or the first commit ended
        just before it published the pointer.

        A later state means that the pointer is lost. To call that workspace empty would let
        the next cleanup take every capture in it for a leftover."""
        found = {name: self.record("manifests", name) for name in self._sealed("manifests")}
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
            publish_state(self.pointer, dict(manifest=digest(manifest)))

    def commit(self, manifest):
        manifest["revision"] += 1
        key = digest(manifest)
        seal(self.path / "manifests" / key, manifest)
        self.before_publish()
        publish_state(self.pointer, dict(manifest=key))

    def dataset(self, version):
        directory = self.path / "datasets" / checked(version)
        data = _named(directory / "descriptor.json", version, "descriptor")
        return dict(data, directory=self.path / "work" / checked(data["generation"]))

    def places(self, version):
        """The directories an input version needs. Two versions share one copy of the captures
        when a recording was imported as a file first and as a verified recording later."""
        directory = self.dataset(version)["directory"]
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

    def publish_snapshot(self, manifest, snapshot, inputs):
        """Make a new or earlier snapshot current. The caller holds the workspace."""
        key = digest(snapshot)
        if manifest["current_snapshot"] != key:
            seal(self.path / "snapshots" / key, snapshot)
            manifest["snapshots"][key] = inputs.copy()
            manifest["current_snapshot"] = key
            manifest.get("discarded", {}).pop(key, None)
            self.open_snapshot(manifest, key)
            self.commit(manifest)
        else:
            self.open_snapshot(manifest, key)
        return key

    def open_snapshot(self, manifest, key):
        if revision := manifest.get("discarded", {}).get(checked(key)):
            raise Problem("snapshot_discarded", key, "choose_snapshot", revision=revision)
        if key not in manifest["snapshots"]:
            raise Problem("snapshot_dependency_missing", "snapshot", "restore_dependency")
        if self._opened is None:
            return self._open(manifest, key)
        if key not in self._opened:
            self._opened[key] = self._open(manifest, key)
        snapshot, datasets = self._opened[key]
        return snapshot, datasets.copy()

    def _open(self, manifest, key):
        snapshot = self.record("snapshots", key)
        datasets = {}
        missing = []
        for name, version in manifest["snapshots"][key].items():
            data = self.dataset(version)
            datasets[name] = data
            for row in data["objects"]:
                source = f"sources/{row['member']}.pcap"
                if row["status"] == "committed" and not (data["directory"] / source).is_file():
                    missing.append(f"{name}/{source}")
            for path, expected in data["dependencies"].items():
                file = confined(data["directory"], path)
                if not file.is_file():
                    missing.append(f"{name}/{path}")
                elif file_hash(file) != expected:
                    raise Problem("identity_mismatch", path, "restore_dependency", input=name)
        if missing:
            raise Problem(
                "snapshot_dependency_missing", "receipts", "restore_dependency", missing=missing
            )
        if sorted(digest(d["entry"]) for d in datasets.values()) != sorted(
            digest(entry) for entry in snapshot["inputs"]
        ):
            raise Problem("snapshot_mismatch", "inputs", "reopen_under_snapshot")
        if snapshot["projections"]["derived"].get("live") != _live_binding(datasets.values()):
            raise Problem("snapshot_mismatch", "live", "reopen_under_snapshot")
        return snapshot, datasets

    def refresh(self, manifest, native, profile, maps=None):
        data = [self.dataset(v) for v in manifest["inputs"].values()]
        if not data:
            raise Problem("no_inputs", "workspace", "import_capture")
        from . import replay, topology

        annotations = None
        if current := manifest["current_snapshot"]:
            previous = self.record("snapshots", current)
            annotations = topology.load(self, previous)
            if maps is None:
                replay.model(self, previous)
                maps = previous["analysis"]["maps"]
        analysis = snapshots.analysis(
            snapshots.executable_hashes(native.paths),
            digest(profile),
            maps or (),
            annotation_revision=annotations["revision"] if annotations else "0",
        )
        projections = [snapshots.search_identity(d["projection"]) for d in data if d["projection"]]
        if any(p != projections[0] for p in projections):
            raise Problem("projection_mismatch", "session_search", "rebuild")
        from . import quality, timeline, topology_graph, transaction_rows

        snapshot = snapshots.build(
            [d["entry"] for d in data],
            analysis,
            projections[0] if projections else None,
            derived={
                "transaction": transaction_rows.identity(),
                "quality": quality.identity(),
                "topology": topology_graph.identity(),
                "timeline": timeline.identity(),
            },
        )
        if annotations:
            snapshot["projections"]["derived"]["annotations"] = topology.binding(annotations)
        if live := _live_binding(data):
            snapshot["projections"]["derived"]["live"] = live
        key = self.publish_snapshot(manifest, snapshot, manifest["inputs"])
        return dict(snapshot=key, **snapshot)


def file_hash(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def inspect_file(path, flag, destination=None, *, maximum=MAX_SOURCE):
    sha = hashlib.sha256()
    length = 0
    with path.open("rb") as src:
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
        path = confined(directory, artifact)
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


def size(root, request, maximum):
    """The size of the files to import. `collect` checks everything else about them."""
    path = confined(root, request.get("path"))
    files = [path / "capture.pcapng" if path.is_dir() else path]
    if path.suffix.lower() == ".json" and path.is_file():
        members = read(path, 1 << 20)["members"]
        files = [path.parent / f"{n}.pcap" for n in range(1, len(members) + 1)]
    total = sum(p.stat().st_size for p in files if p.is_file())
    if total > maximum:
        raise Problem("import_bytes", "source", "reduce_input", limit=maximum)
    return total


def collect(root, request, flag, maximum=MAX_SOURCE):
    name = request.get("path")
    path = confined(root, name)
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
        key = digest([header["capture_point"], header["epoch"]])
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
            path = confined(root, name)
        obj = dict(store="local", key=name, version="v1")
        key = digest([obj, point])
        members = [dict(sequence=0, object=obj)]
    files = {}
    objects = []
    total = 0
    for n, m in enumerate(members, int(declared)):
        if type(m["sequence"]) is not int or n != m["sequence"]:
            raise Problem("chain_sequence", "member", "replace_member", member=n)
        src = confined(path.parent, f"{n}.pcap") if declared else path
        if n in gaps:
            if src.exists():
                raise Problem("member_present", "member", "check_request", member=n)
            length, sha = 0, None
        else:
            if not src.is_file():
                raise Problem(
                    "chain_member_missing", "member", "supply_member", member=n, chain=key
                )
            if receipt is None:
                length, sha = inspect_file(src, flag, maximum=maximum)
            else:
                # Staging hashes the bytes as it copies them and compares both fields.
                length, sha = int(receipt["source_bytes"]), receipt["source_sha256"]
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
    return key, declaration, objects, files, receipt


def ingest(repo, manifest, root, request, native, maximum=MAX_SOURCE):
    key, decl, objects, files, receipt = collect(root, request, native.flag, maximum)
    total = sum(row["bytes"] for row in objects)
    previous = None
    for other, version in manifest["inputs"].items():
        data = repo.dataset(version)
        if key == other:
            previous = data
        established = {
            digest(item["object"]): item["sha256"] for item in data["objects"] if item["sha256"]
        }
        for row in objects:
            old = established.get(digest(row["object"]))
            if old and old != row["sha256"]:
                raise Problem(
                    "source_mismatch",
                    "member",
                    "replace_member",
                    field="object_version",
                    member=row["member"],
                )
            if old and receipt is not None and "live" in data:
                if data["live"]["receipt_sha256"] != digest(receipt):
                    raise Problem(
                        "source_mismatch",
                        "member",
                        "replace_member",
                        field="live_receipt",
                        member=0,
                    )
    if decl:
        for m, row in zip(decl["members"], objects, strict=True):
            if row["sha256"] and m.get("expected_sha256", row["sha256"]) not in (
                None,
                row["sha256"],
            ):
                raise Problem(
                    "source_mismatch",
                    "member",
                    "replace_member",
                    field="source_sha256",
                    member=row["member"],
                )
    envelope = digest(decl)
    if previous:
        if previous["objects"] == objects and previous["declaration"] == envelope:
            for row in objects:
                if (
                    row["sha256"]
                    and file_hash(previous["directory"] / "sources" / f"{row['member']}.pcap")
                    != row["sha256"]
                ):
                    raise Problem("source_mismatch", "stored_source", "restore_dependency")
            if receipt is not None and "live" not in previous:
                # Upgrade a file-only import by sealing a new descriptor for the same bytes.
                data = {k: v for k, v in previous.items() if k not in ("directory", "indexes")}
                return _publish(repo, manifest, key, data, receipt, native.flag)
            return dict(input=key, changed=False, revision=manifest["revision"])
        if len(previous["objects"]) > len(objects):
            raise Problem("chain_sequence", "member", "replace_member")
    elif len(manifest["inputs"]) >= MAX_DATASETS:
        raise Problem("input_limit", "workspace", "reduce_input")
    generation = digest([key, envelope, objects, manifest["inputs"].get(key)])
    directory = repo.path / "work" / generation
    if directory.exists():
        # This import was started before and never published.
        unused = repo.unused(manifest)
        if directory not in unused:
            raise Problem("interrupted_generation", "generation", "inspect_workspace")
        for path in unused:
            shutil.rmtree(path)
    directory.mkdir()
    try:
        sources = directory / "sources"
        sources.mkdir()
        for n, path in files.items():
            row = objects[n - int(bool(decl))]
            with (sources / f"{n}.pcap").open("xb") as out:
                if inspect_file(path, native.flag, out) != (row["bytes"], row["sha256"]):
                    raise Problem("source_mismatch", "member", "replace_member", member=n)
                out.flush()
                os.fsync(out.fileno())
        sync(sources)
        if previous:

            def copy(source, target):
                native.check_space()
                shutil.copyfile(source, target)

            shutil.copytree(
                previous["directory"] / "ledger", directory / "ledger", copy_function=copy
            )
            for folder, _, names in os.walk(directory / "ledger", topdown=False):
                for filename in names:
                    check_cancel(native.flag)
                    with (Path(folder) / filename).open("rb") as f:
                        os.fsync(f.fileno())
                sync(folder)
        native.check_space()
        # Even a slow disk reads 2 MiB a second.
        call = partial(native, seconds=30 + total // (2 * MIB))
        data = index(call, directory, decl, objects, previous, request.get("capture_point"))
        # Include the cursor and its history pages as well as each active index.
        # Search projections are disposable and checked separately at query time.
        deps = {
            p.relative_to(directory).as_posix(): file_hash(p)
            for p in census(directory / "ledger").files
        }
        if decl:
            deps["chain.json"] = file_hash(directory / "chain.json")
        data.update(declaration=envelope, dependencies=deps, generation=generation)
        sync(directory)
        sync(directory.parent)
    except BaseException:
        shutil.rmtree(directory)
        raise
    return _publish(repo, manifest, key, data, receipt, native.flag, directory)


def _publish(repo, manifest, key, data, receipt, flag, staged=None):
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
            if staged is not None or target.is_symlink():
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
            repo.commit(manifest)
        finally:
            retained = (repo.published() or initial())["inputs"].get(key) == version
        return dict(input=key, changed=True, revision=manifest["revision"])
    finally:
        if not retained:
            if staged is not None:
                shutil.rmtree(staged)
            if location is not None and location.exists():
                shutil.rmtree(location)
