"""Run the built `pcap-depth` binary from Python tests.

The binary is the one `cargo test --workspace` builds (the `test` gate of
scripts/check.py), found under CARGO_TARGET_DIR the way scripts/golden.py finds it.
Tests that need it skip, naming the missing path, when it has not been built.
"""

from __future__ import annotations

import os
import subprocess
import unittest
from pathlib import Path

from tools.tests import ROOT

TIMEOUT_SECONDS = 120


def binary(name: str = "pcap-depth") -> Path:
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    if not target.is_absolute():
        target = ROOT / target
    return target / "debug" / name


def require_binary(case: unittest.TestCase, name: str = "pcap-depth") -> Path:
    path = binary(name)
    if not path.is_file():
        case.skipTest(f"{path} is not built; run `cargo test --workspace` first")
    return path


def run(path: Path, *arguments: str | os.PathLike) -> subprocess.CompletedProcess:
    """Runs the binary and fails with its stderr unless it exits 0."""
    done = subprocess.run(
        [str(path), *map(str, arguments)],
        cwd=ROOT,
        capture_output=True,
        timeout=TIMEOUT_SECONDS,
        check=False,
    )
    if done.returncode != 0:
        raise AssertionError(
            f"{path.name} {' '.join(map(str, arguments))} exited {done.returncode}: "
            + done.stderr.decode("utf-8", "replace")
        )
    return done
