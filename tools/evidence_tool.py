#!/usr/bin/env python3
"""Offline evidence tooling. No network access occurs except explicit corpus fetch."""

from __future__ import annotations

import sqlite3
import subprocess
import sys
from pathlib import Path

if not __package__:
    # Started by path (`python3 tools/evidence_tool.py …`) rather than with `-m`: the
    # repository root, where the `tools` package lives, is not on the import path yet.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.evidence.common import InvalidEvidence  # noqa: E402


def main() -> int:
    if len(sys.argv) < 2:
        print(
            "usage: evidence_tool.py index|oracle|corpus|differential|minimize|benchmark ...",
            file=sys.stderr,
        )
        return 2
    command, args = sys.argv[1], sys.argv[2:]
    if command == "index":
        from tools.evidence.index import main as run
    elif command == "oracle":
        from tools.evidence.oracles import main as run
    elif command == "corpus":
        from tools.evidence.corpus import main as run
    elif command == "differential":
        from tools.evidence.differential import main as run
    elif command == "minimize":
        from tools.evidence.minimize import main as run
    elif command == "benchmark":
        from tools.evidence.benchmark import main as run
    else:
        print(f"unknown tool: {command}", file=sys.stderr)
        return 2
    try:
        return run(args)
    except (
        InvalidEvidence,
        ValueError,
        OSError,
        sqlite3.Error,
        subprocess.SubprocessError,
    ) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
