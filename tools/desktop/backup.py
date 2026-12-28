"""Copy an idle investigation to a new directory, checking all evidence before and after."""

import argparse
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

from tools.evidence.incoming import Incoming

from .investigation import health, integrity, recovery, views
from .investigation.common import MIB, Problem, digest, sync
from .investigation.repository import Repository, file_hash
from .storage import census, interruptible, ownership, private_files
from .workspace import Workspace

# Rebuilt from the evidence on first use, or left by an interrupted replay.
SKIPPED = {
    "session-views",
    "replay-work",
    "search.v1",
    "plans.v1",
    "recorders",
    # They are about the files of this copy, and a repair that was not finished.
    health.FOLDER,
    health.STAGE,
    recovery.RECEIPT,
}


def require(ok, code, artifact, action="check_request", **details):
    if not ok:
        raise Problem(code, str(artifact), action, **details)


def stored(repo, name):
    """A file of a workspace. A backup to restore can lie where other people can write."""
    way = Incoming(repo.path.parent) / repo.path.name
    for part in Path(name).parts:
        way /= part
    return way


def inventory(repo):
    """Every file to copy. The search catalogs hold absolute paths and are rebuilt instead."""
    require(not repo.path.is_symlink(), "invalid_path", repo.path)
    rows = []
    for path in sorted(census(repo.path).files):
        name = path.relative_to(repo.path)
        # A stopped program can leave the journal of a database that is not copied.
        if name.parts[0].removesuffix("-journal") in SKIPPED:
            continue
        if name.parts[0] == "work" and (
            name.parts[2:3] == ("catalog",) or name.parts[2:4] == ("ledger", "quarantine")
        ):
            continue
        with stored(repo, name).open() as file:
            sha = hashlib.file_digest(file, "sha256").hexdigest()
            rows.append(dict(path=name.as_posix(), bytes=file.tell(), sha256=sha))
    return rows


def check_copy(path, row):
    require(
        path.is_file()
        and not path.is_symlink()
        and path.stat().st_size == row["bytes"]
        and file_hash(path) == row["sha256"],
        "copy_mismatch",
        row["path"],
        "retry",
    )


def copy_file(source, target, row):
    target.parent.mkdir(parents=True, exist_ok=True)
    with source.open("rb") as src, target.open("xb") as dst:
        shutil.copyfileobj(src, dst)
        dst.flush()
        os.fsync(dst.fileno())
    check_copy(target, row)


def intact(repo, state):
    """Refuse a workspace with any damaged evidence, and say which. Return what is damaged and
    in no snapshot, which the copy then has as it is."""
    damage, unused = integrity.examine(repo, state)
    require(
        not damage,
        "evidence_damaged",
        repo.path,
        "restore_dependency",
        total=len(damage),
        items=damage[: integrity.NAMED],
    )
    return unused[: integrity.NAMED]


def restage(native, datasets):
    """Make the search catalogs again. The versions of a rotation share one, and the newest
    brings nearly all that the others need."""
    chains = [data for data in datasets if data["projection"] is not None]
    known = set()
    for data in sorted(chains, key=lambda data: data.get("step", 0), reverse=True):
        if data["directory"] not in known or not views.staged(native, data):
            views.restage(native, data)
        known.add(data["directory"])


def transfer(source, destination, binary, expected=None):
    source = source.resolve(strict=True)
    require(destination.name not in ("", ".", ".."), "invalid_path", destination)
    destination = destination.parent.resolve(strict=True) / destination.name
    require(source not in destination.parents, "invalid_path", destination)
    repo = Repository(source)
    with ownership(source) as owner:
        recovery.after(owner, repo)
        require(repo.pointer.is_file(), "missing_manifest", repo.pointer)
        rows = inventory(repo)
        identity = digest(rows)
        require(
            expected is None or identity == expected,
            "backup_mismatch",
            "inventory",
            "inspect_source",
            inventory_sha256=identity,
        )
        size = sum(row["bytes"] for row in rows)
        # Rebuilt catalogs added about three quarters of the copied bytes in local
        # measurements. Small files also round up to a filesystem block each.
        need = 2 * (size + 4096 * len(rows)) + 64 * MIB
        free = shutil.disk_usage(destination.parent).free
        require(free > need, "disk_space", destination, "free_space", needed=need, free=free)
        state = repo.load()
        intact(repo, state)
        destination.mkdir(mode=0o700)
        with ownership(destination):
            workspace = Workspace(destination, destination, binary)
            target = workspace.repo
            pending = destination / "pending"
            for row in rows:
                name = row["path"]
                copy_file(
                    stored(repo, name),
                    pending if name == "current" else target.path / name,
                    row,
                )
            # Somebody could have changed the source since it was checked. Nobody else can
            # write in the copy, so what is checked there is what stays.
            copied = Repository(destination)
            copied.pointer = pending
            require(copied.load() == state, "source_changed", source, "retry")
            unused = intact(copied, state)
            restage(workspace.native, integrity.datasets(target, state))
            for pin in state["snapshots"]:
                snapshot, inputs = target.open_snapshot(state, pin)
                for data in inputs.values():
                    require(
                        views.matches_projection(workspace.native, snapshot, data),
                        "projection_mismatch",
                        pin,
                        "retry",
                    )
            require(inventory(repo) == rows, "source_changed", source, "retry")
            require(
                inventory(target) == [row for row in rows if row["path"] != "current"],
                "copy_mismatch",
                destination,
                "retry",
            )
            # The copy becomes a workspace only here. Until then it has no current state.
            os.link(pending, target.pointer)
            sync(target.path)
            pending.unlink()
            sync(destination)
    return dict(
        inventory_sha256=identity,
        compared_with_expected=expected is not None,
        files=len(rows),
        bytes=size,
        snapshots=len(state["snapshots"]),
        current_snapshot=state["current_snapshot"],
        unused_damaged=unused,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--expected-sha256", help="inventory_sha256 printed by the backup")
    args = parser.parse_args()
    interruptible()
    private_files()
    try:
        receipt = transfer(args.source, args.destination, args.bin_dir, args.expected_sha256)
    except Problem as error:
        failure = error.as_dict()
    except (OSError, ValueError) as error:
        failure = dict(error=type(error).__name__, detail=str(error))
    except KeyboardInterrupt:
        failure = dict(error="interrupted")
    else:
        print(json.dumps(receipt))
        return 0
    print(json.dumps(failure), file=sys.stderr)
    print("Nothing was published. Delete any incomplete copy.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
