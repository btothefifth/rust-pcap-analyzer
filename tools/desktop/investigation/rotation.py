"""One growing store for each rotated capture.

Importing the next file adds that file, its index and one step. Nothing from earlier files
is copied or changed. A version of the rotation names a step and reads the ledger as it was
at the cursor of that step, so every earlier version keeps working beside later ones.

    sources/N.pcap   the captures
    ledger/          the native ledger, which only grows
    steps/N.json     what import N added, linked to the step before it by its digest
    catalog/         made from the rest: search documents and the declaration as one file

The steps say which files belong to the store. Whatever else is there was left by an import
that was never published, and `rewind` removes it.
"""

import os
import shutil
from contextlib import suppress

from ..resources import publish_state
from ..storage import census
from .common import (
    HEX,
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

STEP = "pcap-evidence.rotation-step.v1"
VERSION = "pcap-evidence.rotation-version.v1"
CATALOG = "catalog"
# The declaration that native commands read while an import runs.
PROPOSED = "chain.next.json"
_DECLARATION = 1 << 20


def schema(header):
    """The format of a declaration with this header. One that has lines needs a reader that
    knows them."""
    return "pcap-evidence.capture-chain." + ("v2" if "lines" in header else "v1")


def key(header):
    return digest([header["capture_point"], header["epoch"]])


def place(repo, rotation):
    return repo.path / "work" / digest(["rotation-store.v1", rotation])


def _name(n):
    return f"steps/{n:06}.json"


def head(data):
    """The last step of a version, and its digest."""
    return _name(data["step"]), data["step_sha256"]


def _load(directory, count, head):
    """Read the steps up to one version. Each names the digest of the step before it."""
    found = []
    for n in range(count, 0, -1):
        try:
            step = read(directory / _name(n))
        except Problem as problem:
            raise Problem(problem.code, _name(n), "restore_dependency") from problem
        except ValueError:
            step = None  # Cut short or overwritten.
        if digest(step) != head:
            raise Problem("identity_mismatch", _name(n), "restore_dependency")
        if step["schema"] != STEP:
            raise Problem("unknown_record", _name(n), "update_program")
        found.append((head, step))
        head = step["previous"]
    if head is not None:
        raise Problem("identity_mismatch", _name(1), "restore_dependency")
    return found[::-1]


def expand(data, known):
    """The same record as for a single capture, put together from the steps.

    `known` keeps the steps read before. They cannot change under their digest."""
    directory = data["directory"]
    count, head = data["step"], checked(data["step_sha256"])
    steps = known.get(directory.name, [])
    if len(steps) < count or steps[count - 1][0] != head:
        steps = known[directory.name] = _load(directory, count, head)
    rows, files = {}, {}
    for n, (sha, step) in enumerate(steps[:count], 1):
        rows.update((row["entry"]["member"], row) for row in step["members"])
        files.update(step["files"])
        files[_name(n)] = sha
        header, view = step["declaration"], step["projection"]
    rows = [rows[n] for n in range(1, len(rows) + 1)]
    declared = dict(header, members=[row["declared"] for row in rows])
    return dict(
        data,
        declared=declared,
        declaration=digest(declared),
        objects=[
            dict(
                member=row["entry"]["member"],
                object=row["declared"]["object"],
                bytes=row["bytes"],
                sha256=row["sha256"],
                status=row["entry"]["status"],
            )
            for row in rows
        ],
        runs={str(row["entry"]["member"]): _run(row["entry"]) for row in rows},
        figures={row["entry"]["member"]: row["figures"] for row in rows if "figures" in row},
        dependencies=files,
        projection=dict(
            view, members=[row["entry"] for row in rows], indices=[row["index"] for row in rows]
        ),
    )


def history(data, known):
    """Each version up to this one, from the steps that are kept in `known`."""
    steps = known[data["directory"].name]
    for n, (sha, step) in enumerate(steps[: data["step"]], 1):
        yield expand(dict(data, step=n, step_sha256=sha), known), step


def _run(entry):
    return "ledger/prepared/" + checked(entry["receipt_sha256"])


def chain_file(data):
    """Where native commands find the declaration."""
    return data["directory"] / (CATALOG if "step" in data else "") / "chain.json"


def declare(data):
    """Write that file if it is missing or belongs to an earlier version. One that goes on
    longer serves this version too, because each reads the ledger at its own cursor."""
    if "step" not in data:
        return
    path, declared = chain_file(data), data["declared"]
    count = len(declared["members"])
    if path.is_file():
        try:
            found = read(path, _DECLARATION)
            if dict(found, members=found["members"][:count]) == declared:
                return
        except (Problem, ValueError, KeyError, TypeError):
            pass
    path.parent.mkdir(exist_ok=True)
    _vacate(path)
    publish_state(path, declared, maximum=_DECLARATION)


def _vacate(path):
    """Remove a directory from the place of a file of the catalog. All in there is made again."""
    if path.is_dir():
        shutil.rmtree(path)


def _mine(directory):
    """The size of every file of the store that is not made from the others."""
    start = len(os.path.join(directory, ""))
    names = ((name[start:].replace(os.sep, "/"), n) for name, n in census(directory).names.items())
    return {name: size for name, size in names if name.partition("/")[0] != CATALOG}


def _owned(data):
    """What the version needs. A step records the size of a capture, but not of other files."""
    captures = {
        f"sources/{row['member']}.pcap": row["bytes"]
        for row in data["objects"]
        if row["status"] == "committed"
    }
    return captures | dict.fromkeys(data["dependencies"])


def leftovers(data):
    """What the store holds beyond this version. For the newest one that is what an unfinished
    import added, because every earlier one needs only files that the newest one names too."""
    directory = data["directory"]
    present, owned = _mine(directory), _owned(data)
    if missing := sorted(
        name
        for name, size in owned.items()
        if present.get(name) is None or size not in (None, present[name])
    ):
        # Something published is gone. Keep the rest for whoever repairs it.
        raise Problem(
            "snapshot_dependency_missing", "receipts", "restore_dependency", missing=missing
        )
    # The newest cursor goes first. The ledger finds its end by looking for the first number
    # that is missing, so the ones before it must stay without a hole.
    return [directory / name for name in sorted(present.keys() - owned.keys(), reverse=True)]


def rewind(data, extra=None):
    """Return to the newest published version. Return how many files and bytes went."""
    directory = data["directory"]
    extra = leftovers(data) if extra is None else extra
    size = sum(path.stat().st_size for path in extra)
    if extra:
        # First, because only the leftovers show that this is still to be done.
        forget(data)
    for path in extra:
        path.unlink()
    for top in directory.iterdir():
        if top.name != CATALOG and top.is_dir():
            for folder, _, files in os.walk(top, topdown=False):
                # A folder inside may have gone just now, so look again.
                if not files and folder != str(top) and not os.listdir(folder):
                    os.rmdir(folder)
    for path in {path.parent for path in extra if path.parent.is_dir()}:
        sync(path)
    return len(extra), size


def forget(data):
    """Take out of the catalog what it holds of files that do not belong to this version."""
    directory = data["directory"]
    known = set()
    for name in data["dependencies"]:
        if name.startswith("steps/"):
            for row in read(directory / name)["members"]:
                known.add(row["entry"]["receipt_sha256"])
                known.add((row["index"] or {}).get("index"))
    catalog = directory / CATALOG
    # These two name captures. A refused one may come back corrected under the same name.
    shutil.rmtree(catalog / "sources", ignore_errors=True)
    _vacate(catalog / "chain.json")
    (catalog / "chain.json").unlink(missing_ok=True)
    for path in catalog.glob("indices/*"):
        if path.name not in known:
            shutil.rmtree(path)
    if (catalog / "objects").is_dir():
        for path in census(catalog / "objects").files:
            if HEX.fullmatch(path.name) and path.name not in known:
                path.unlink()


def empty(directory):
    """Remove the search documents. They are made from the rest."""
    for name in ("indices", "objects", "sources"):
        shutil.rmtree(directory / CATALOG / name, ignore_errors=True)


def signature(path):
    return numbers(path.stat())


def numbers(info):
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def imported(repo, manifest, rotation):
    """The stored members, and how the files of the recorder looked when they were read."""
    data = repo.newest(manifest, rotation)
    if data is None:
        return [], {}
    try:
        seen = read(data["directory"] / CATALOG / "recorder.json", _DECLARATION)
    except (Problem, ValueError):
        seen = {}
    return data["objects"], seen if isinstance(seen, dict) else {}


def unchanged(path, seen):
    """Whether a file of the recorder is still the one that was imported. On Linux and macOS
    the system sets the last of these numbers on every write, whatever a program does to the
    others. Windows gives the time of creation there, so a program that keeps the size and
    puts the time back is not noticed."""
    return seen is not None and signature(path) == seen


def remember(repo, rotation, seen):
    """Note how the files of the recorder looked. Without this note the next import reads them
    again, so a failure here is none of the import."""
    path = place(repo, rotation) / CATALOG / "recorder.json"
    with suppress(OSError):
        _vacate(path)
        publish_state(path, seen, maximum=_DECLARATION)


def _copy(source, target, native, expected):
    from .repository import inspect_file

    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("xb") as out:
        size, sha = inspect_file(source, native.flag, out, maximum=2 * MAX_SOURCE)
        out.flush()
        os.fsync(out.fileno())
    return sha == expected["sha256"] and size == expected.get("bytes", size)


def _adopt(directory, previous, native):
    """Start a store from a version in the earlier layout, which had a directory of its own.
    That directory stays as it is for the snapshots that name it."""
    if any(len(index["receipts"]) != 1 for index in previous["projection"]["indices"]):
        raise Problem("projection_mismatch", "session_search", "import_again")
    captures = {
        f"sources/{row['member']}.pcap": row["sha256"]
        for row in previous["objects"]
        if row["status"] == "committed"
    }
    files = {k: v for k, v in previous["dependencies"].items() if k != "chain.json"}
    since = 0
    for name, sha in (captures | files).items():
        source = confined(previous["directory"], name)
        since += source.stat().st_size
        if since > 64 * MIB:
            # This measures the whole workspace, so once for each file would be too much.
            native.check_space()
            since = 0
        if not _copy(source, directory / name, native, dict(sha256=sha)):
            raise Problem("source_mismatch", "stored_source", "restore_dependency")
    for folder in {(directory / name).parent for name in files}:
        sync(folder)
    return files


def _rows(data):
    """What a step records of each member, in order."""
    view = data["projection"]
    parts = data["declared"]["members"], view["members"], view["indices"], data["objects"]
    figures = data.get("figures", {})
    return [
        dict(declared=row, entry=entry, index=index, bytes=item["bytes"], sha256=item["sha256"])
        | (dict(figures=figures[item["member"]]) if item["member"] in figures else {})
        for row, entry, index, item in zip(*parts, strict=True)
    ]


def _step_doc(data, previous, rows, files):
    view = {k: v for k, v in data["projection"].items() if k not in ("members", "indices")}
    return dict(
        schema=STEP,
        previous=previous,
        declaration={k: v for k, v in data["declared"].items() if k != "members"},
        projection=view,
        members=rows,
        files=files,
    )


def _append(directory, step, count, entry, pin):
    """Seal one step and return the version that ends with it."""
    seal(directory / _name(count), step)
    return dict(
        schema=VERSION,
        entry=entry,
        generation=directory.name,
        step=count,
        step_sha256=digest(step),
        pin=pin,
    )


def _create(directory, previous, native):
    for name in ("", "sources", "steps", CATALOG):
        (directory / name).mkdir()
    if previous is None:
        return None
    files = _adopt(directory, previous, native)
    data = dict(
        previous,
        declared=read(previous["directory"] / "chain.json", _DECLARATION),
        projection=dict(previous["projection"], supersedes=None),
    )
    step = _step_doc(data, None, _rows(data), files)
    version = _append(directory, step, 1, previous["entry"], previous["pin"])
    return expand(dict(version, directory=directory), {})


def extend(repo, found, previous, native, call):
    """Add the new files to the store. Return the next version, which nothing names yet."""
    from . import ingest, snapshots
    from .repository import file_hash

    decl, objects, files = found.declaration, found.objects, found.files
    directory = place(repo, found.key)
    if previous is None or "step" not in previous:
        previous = _create(directory, previous, native)
    (directory / CATALOG).mkdir(exist_ok=True)
    for n, path in files.items():
        row, target = objects[n - 1], directory / f"sources/{n}.pcap"
        # What a published version has stays.
        if target.exists() or not _copy(path, target, native, row):
            raise Problem("source_mismatch", "member", "replace_member", member=n)
    sync(directory / "sources")
    native.check_space()

    proposed = directory / PROPOSED
    publish_state(proposed, decl, maximum=_DECLARATION)
    result = ingest.advance(call, directory, proposed, objects, previous)
    figures = (previous or {}).get("figures", {}) | (found.figures or {})
    data = dict(declared=decl, objects=objects, projection=result["manifest"], figures=figures)
    rows = _rows(data)
    before = _rows(previous) if previous else []
    changed = [row for n, row in enumerate(rows) if row not in before[n : n + 1]]
    header = ingest.check_members(directory, decl["header"], changed)
    known = previous["dependencies"] if previous else {}
    present = {name for name in _mine(directory) if name.startswith("ledger/")}
    if lost := {name for name in known if name.startswith("ledger/")} - present:
        raise Problem("invalid_index", min(lost), "restore_dependency")
    added = {}
    for name in sorted(present - known.keys()):
        check_cancel(native.flag)
        added[name] = file_hash(directory / name)

    count, last = (previous["step"], previous["step_sha256"]) if previous else (0, None)
    version = _append(
        directory,
        _step_doc(data, last, changed, added),
        count + 1,
        snapshots.chain_entry(header, result["manifest"]),
        [None, checked(result["projection_manifest_sha256"])],
    )
    _vacate(directory / CATALOG / "chain.json")
    os.replace(proposed, directory / CATALOG / "chain.json")
    for folder in (directory / CATALOG, directory, directory.parent):
        sync(folder)
    return version
