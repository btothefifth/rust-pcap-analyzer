"""Copy a quiescent investigation to a new location and rebuild path-bound catalogs."""

import json
import os
import sys
from contextlib import contextmanager
from pathlib import Path

from scripts import demo
from scripts.portable_migration import copy_file, datasets, objects, search
from tools.desktop.investigation import retention, views
from tools.desktop.investigation.common import MIB, digest, sync
from tools.desktop.investigation.repository import Repository, file_hash
from tools.desktop.storage import census
from tools.desktop.workspace import Workspace

MAX_BYTES = 256 * MIB
MAX_ENTRIES = 4096


@contextmanager
def owner(directory):
    lock = directory / ".owner.lock"
    with lock.open("x") as marker:
        try:
            marker.write(str(os.getpid()))
            marker.flush()
            yield
        finally:
            lock.unlink()


def inventory(repo):
    demo.require(not repo.path.is_symlink(), "invalid_path", repo.path)
    files = census(repo.path, max_entries=MAX_ENTRIES)
    demo.require(files.bytes <= MAX_BYTES, "copy_budget", repo.path)
    rows = []
    for path, size in sorted(files.files.items()):
        name = path.relative_to(repo.path)
        if name.parts[0] == "session-views":
            continue
        if name.parts[0] == "work" and name.parts[2:3] == ("catalog",):
            continue
        rows.append(dict(path=name.as_posix(), bytes=size, sha256=file_hash(path)))
    return rows


def validate(repo, state, native=None):
    retention.verify_journal(repo.path)
    for data in datasets(repo, state):
        for item, source in objects(data):
            demo.require(
                source.stat().st_size == item["bytes"] and file_hash(source) == item["sha256"],
                "source_mismatch",
                source.name,
            )
    for pin in state["snapshots"]:
        snapshot, records = repo.open_snapshot(state, pin)
        if native:
            for record in records.values():
                demo.require(
                    views.matches_projection(native, snapshot, record), "projection_mismatch", pin
                )


def transfer(source, destination, binary, expected=None):
    source = source.resolve(strict=True)
    demo.require(destination.name not in ("", ".", ".."), "invalid_path", destination)
    destination = destination.parent.resolve(strict=True) / destination.name
    demo.require(
        source not in destination.parents,
        "invalid_path",
        destination,
    )
    repo = Repository(source)
    with owner(source):
        rows = inventory(repo)
        identity = digest(rows)
        demo.require(expected is None or identity == expected, "backup_mismatch", "inventory")
        state = repo.load()
        demo.require(repo.pointer.is_file(), "missing_manifest", repo.pointer)
        validate(repo, state)
        destination.mkdir(mode=0o700)
        with owner(destination):
            workspace = Workspace(destination, destination, binary)
            target = workspace.repo
            pending = destination / "pending"
            for row in rows:
                name = row["path"]
                copy_file(
                    repo.path / name, pending if name == "current" else target.path / name, row
                )
            for data in datasets(target, state):
                if data["projection"] is not None:
                    search(workspace, data, "sync", data["directory"] / "sources")
                    demo.require(
                        census(target.path, max_entries=MAX_ENTRIES).bytes <= MAX_BYTES,
                        "copy_budget",
                        destination,
                    )
            validate(target, state, workspace.native)
            demo.require(inventory(repo) == rows, "source_changed", source)
            demo.require(
                inventory(target) == [r for r in rows if r["path"] != "current"],
                "copy_mismatch",
                destination,
            )
            os.link(pending, target.pointer)
            sync(target.path)
            pending.unlink()
            sync(destination)
    return dict(
        inventory_sha256=identity,
        files=len(rows),
        bytes=sum(row["bytes"] for row in rows),
        snapshots=len(state["snapshots"]),
        current_snapshot=state["current_snapshot"],
    )


def main():
    parser = demo.common_parser(__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--expected-sha256")
    args = parser.parse_args()
    sys.addaudithook(demo.offline)
    try:
        demo.preflight(args.bin, args.destination.parent, args.external_bytes)
        print(json.dumps(transfer(args.source, args.destination, args.bin, args.expected_sha256)))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.exit(1, f"Backup failed. Leave any incomplete copy unused. {exc}\n")


if __name__ == "__main__":
    main()
