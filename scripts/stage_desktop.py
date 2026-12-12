"""Stage or check a relocatable, local-only investigation directory."""

import hashlib
import os
import platform
import stat
import subprocess
import sys
from pathlib import Path

from scripts import demo
from scripts.demo import require
from tools.desktop.investigation.common import BINARIES, MIB, Problem, canonical, digest, read, seal

MAX_FILES = 1024
MAX_BYTES = 512 * MIB
MANIFEST = "desktop-manifest.json"
PROGRAMS = (*BINARIES, "pcap-product")


def sources(root, binary, *, windows=os.name == "nt"):
    yield "LICENSE", root / "LICENSE"
    for name in PROGRAMS:
        if windows:
            name += ".exe"
        yield "bin/" + name, binary / name
    for name in (
        "__init__",
        "demo",
        "fixture_builder",
        "portable_migration",
        "backup_workspace",
        "stage_desktop",
    ):
        yield f"scripts/{name}.py", root / "scripts" / (name + ".py")
    tracked = subprocess.check_output(
        ["git", "ls-files", "-z", "--", "tools", "docs/schemas", "desktop/web"],
        cwd=root,
        timeout=15,
    )
    for name in tracked.decode().split("\0"):
        path = Path(name)
        if "tests" in path.parts or name.endswith(".test.mjs"):
            continue
        if (
            (name.startswith("tools/") and path.suffix == ".py")
            or (name.startswith("docs/schemas/") and path.suffix == ".json")
            or (name.startswith("desktop/web/") and path.suffix in {".html", ".css", ".js", ".mjs"})
        ):
            yield name, root / name


def inventory(root):
    items = {}
    size = 0
    for count, path in enumerate(root.rglob("*"), 1):
        require(count <= MAX_FILES + 128, "package_limit", "directory")
        info = path.lstat()
        mode = info.st_mode
        require(not demo.reparse_point(info), "package_file", path)
        if stat.S_ISDIR(mode):
            continue
        name = path.relative_to(root).as_posix()
        require(stat.S_ISREG(mode), "package_file", name)
        if name == MANIFEST:
            continue
        size += info.st_size
        require(len(items) < MAX_FILES and size <= MAX_BYTES, "package_limit", name)
        if os.name == "posix":
            expected_mode = 0o755 if name.startswith("bin/") else 0o644
            require(stat.S_IMODE(mode) == expected_mode, "package_mode", name)
        else:
            require(mode & stat.S_IWRITE, "package_mode", name)
        with path.open("rb") as stream:
            items[name] = hashlib.file_digest(stream, "sha256").hexdigest()
    return dict(system=platform.system(), machine=platform.machine(), bytes=size, files=items)


def verify(root, expected):
    manifest = read(root / MANIFEST)
    require(digest(manifest) == expected, "package_pin", MANIFEST)
    require(inventory(root) == manifest, "package_mismatch", MANIFEST)
    return dict(manifest_sha256=expected, files=len(manifest["files"]), bytes=manifest["bytes"])


def stage(root, binary, destination):
    size = 0
    destination.mkdir(mode=0o700)
    for count, (name, path) in enumerate(sources(root, binary), 1):
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and not demo.reparse_point(info), "package_file", name)
        remaining = info.st_size
        size += remaining
        require(count <= MAX_FILES and size <= MAX_BYTES, "package_limit", name)
        output = destination / name
        output.parent.mkdir(parents=True, exist_ok=True)
        with path.open("rb") as source, output.open("xb") as sink:
            while remaining:
                chunk = source.read(min(remaining, MIB))
                require(chunk, "package_changed", name)
                sink.write(chunk)
                remaining -= len(chunk)
            require(not source.read(1), "package_changed", name)
        output.chmod(0o755 if name.startswith("bin/") else 0o644)
    manifest = inventory(destination)
    seal(destination / MANIFEST, manifest)
    return verify(destination, digest(manifest))


def main():
    parser = demo.common_parser(__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--verify", metavar="MANIFEST_SHA256")
    args = parser.parse_args()
    try:
        if args.verify is not None:
            receipt = verify(args.directory, args.verify)
        else:
            demo.preflight(
                args.bin, args.directory.parent, args.external_bytes, reserve=MAX_BYTES + 8 * MIB
            )
            receipt = stage(demo.ROOT, args.bin, args.directory)
    except Problem as error:
        print(canonical(error.as_dict()).decode(), file=sys.stderr)
        return 1
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(type(error).__name__, file=sys.stderr)
        return 1
    print(canonical(receipt).decode())
    return 0


if __name__ == "__main__":
    sys.exit(main())
