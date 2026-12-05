"""The checked-in fuzz corpus: pack a minimized corpus, unpack it, or replay it.

`fuzz/corpus.tar.gz` holds one directory per fuzz target, each the libFuzzer
`-merge=1` minimization of a campaign's corpus. One archive keeps about ten
thousand small inputs out of the file tree. The archive is deterministic: sorted
members, no owners, and fixed times.

    python3 -m scripts.fuzz_corpus pack DIR          # DIR/<target>/* -> fuzz/corpus.tar.gz
    python3 -m scripts.fuzz_corpus unpack DIR        # fuzz/corpus.tar.gz -> DIR/<target>/*
    python3 -m scripts.fuzz_corpus replay --bin DIR --scratch DIR

`replay` runs each target binary under DIR once over every input of its corpus
(`-runs=0`) and fails if a target has no corpus or any input crashes it. The gate
builds the binaries without coverage instrumentation, with debug assertions and
overflow checks.
"""

from __future__ import annotations

import argparse
import gzip
import io
import os
import subprocess
import sys
import tarfile
from pathlib import Path

from scripts.fuzz_campaign import TARGETS

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / "fuzz" / "corpus.tar.gz"


def pack(source: Path) -> None:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for target in TARGETS:
            files = sorted((source / target).iterdir())
            if not files:
                raise SystemExit(f"fuzz_corpus: no inputs for {target}")
            for path in files:
                data = path.read_bytes()
                member = tarfile.TarInfo(f"{target}/{path.name}")
                member.size, member.mtime, member.mode = len(data), 0, 0o644
                archive.addfile(member, io.BytesIO(data))
    with ARCHIVE.open("wb") as out, gzip.GzipFile(fileobj=out, mode="wb", mtime=0) as packed:
        packed.write(buffer.getvalue())


def unpack(destination: Path) -> None:
    with tarfile.open(ARCHIVE, mode="r:gz") as archive:
        archive.extractall(destination, filter="data")


def replay(binaries: Path, scratch: Path) -> int:
    scratch.mkdir(parents=True, exist_ok=False)
    unpack(scratch)
    # The libFuzzer wrapper skips the target body when this is set.
    environment = {k: v for k, v in os.environ.items() if k != "RUST_LIBFUZZER_DEBUG_PATH"}
    failed = []
    for target in TARGETS:
        corpus = scratch / target
        inputs = sum(1 for _ in corpus.iterdir()) if corpus.is_dir() else 0
        result = subprocess.run(
            [str(binaries / target), "-runs=0", str(corpus)],
            capture_output=True,
            text=True,
            check=False,
            env=environment,
        )
        print(f"{target}: {inputs} inputs, exit {result.returncode}", flush=True)
        if inputs == 0 or result.returncode != 0:
            failed.append(target)
            sys.stderr.write(result.stderr[-4000:])
    if failed:
        print(f"fuzz_corpus: failed: {', '.join(failed)}", file=sys.stderr)
    return 1 if failed else 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("pack").add_argument("directory", type=Path)
    sub.add_parser("unpack").add_argument("directory", type=Path)
    r = sub.add_parser("replay")
    r.add_argument("--bin", type=Path, required=True)
    r.add_argument("--scratch", type=Path, required=True)
    arguments = parser.parse_args(argv)
    if arguments.action == "pack":
        pack(arguments.directory)
    elif arguments.action == "unpack":
        unpack(arguments.directory)
    else:
        return replay(arguments.bin, arguments.scratch)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
