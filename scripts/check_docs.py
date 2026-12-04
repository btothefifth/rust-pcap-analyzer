#!/usr/bin/env python3
"""The `docs` gate: Markdown links resolve, and the living documents carry no
work-log residue.

    python3 -m scripts.check_docs     (from the repository root)

Every tracked Markdown file is checked for relative links whose target file
does not exist. Outside the history kept on purpose (`docs/archive/`,
`docs/adr/`, `CHANGELOG.md`) a document must not name a calendar date, a pull
request or a commit: those describe when something happened, which belongs in
git and the changelog, not in a description of what the code does. Archived
documents keep their original bytes, so their links are not resolved. A commit is
any 7-40 digit hexadecimal token that git resolves to a commit object, so
protocol bytes in examples are not mistaken for one.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Paths (prefixes, relative to the root) where dated history is kept on purpose.
# AGENTS.md holds the owner's operating constraints, dated where they changed.
HISTORY = ("docs/archive/", "docs/adr/", "CHANGELOG.md", "AGENTS.md")
# Archived documents describe past trees; their links named files that have
# since moved, and they keep their original bytes.
UNCHECKED_LINKS = ("docs/archive/",)

LINK = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
DATE = re.compile(r"(?<![0-9])20[0-9]{2}-[01][0-9]-[0-3][0-9](?![0-9])")
PULL = re.compile(r"\bPR ?#?[0-9]+\b|/pull/[0-9]+\b|\bpull request #[0-9]+\b", re.IGNORECASE)
HEX = re.compile(r"(?<![0-9A-Za-z_])[0-9a-f]{7,40}(?![0-9A-Za-z_])")
FENCE = re.compile(r"^\s*(```|~~~)")


def tracked_markdown() -> list[str]:
    out = subprocess.run(
        ["git", "ls-files", "-z", "--", "*.md"],
        cwd=ROOT,
        check=True,
        capture_output=True,
    ).stdout
    return sorted(name for name in out.decode().split("\0") if name)


def commits(tokens: set[str]) -> set[str]:
    """The tokens that git resolves to a commit object."""
    if not tokens:
        return set()
    ordered = sorted(tokens)
    result = subprocess.run(
        ["git", "cat-file", "--batch-check=%(objecttype)"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        input="".join(f"{token}^{{commit}}\n" for token in ordered).encode(),
    ).stdout.decode()
    return {
        token
        for token, kind in zip(ordered, result.splitlines(), strict=True)
        if kind.strip() == "commit"
    }


def link_target(source: str, target: str) -> Path | None:
    """The file a relative link names, or None for a link the gate does not
    resolve (a URL, a mail address or an in-page anchor)."""
    if re.match(r"^[a-z][a-z0-9+.-]*:", target) or target.startswith("#"):
        return None
    path = target.split("#", 1)[0]
    # A `file.rs:42` link names a line of a file.
    path = re.sub(r":[0-9]+(?:-[0-9]+)?$", "", path)
    base = ROOT if path.startswith("/") else (ROOT / source).parent
    return (base / path.lstrip("/")).resolve()


def check(names: list[str]) -> list[str]:
    failures = []
    residue: list[tuple[str, int, str, str]] = []
    tokens: set[str] = set()
    for name in names:
        text = (ROOT / name).read_text(encoding="utf-8")
        history = name.startswith(HISTORY)
        fenced = False
        for number, line in enumerate(text.splitlines(), 1):
            if FENCE.match(line):
                fenced = not fenced
                continue
            if not fenced and not name.startswith(UNCHECKED_LINKS):
                for target in LINK.findall(line):
                    path = link_target(name, target)
                    if path is not None and not path.exists():
                        failures.append(f"{name}:{number}: link target missing: {target}")
            if history:
                continue
            for match in DATE.finditer(line):
                residue.append((name, number, "date", match.group()))
            for match in PULL.finditer(line):
                residue.append((name, number, "pull request", match.group()))
            for match in HEX.finditer(line):
                token = match.group()
                if re.search(r"[0-9]", token) and re.search(r"[a-f]", token):
                    tokens.add(token)
                    residue.append((name, number, "commit?", token))
    found = commits(tokens)
    for name, number, kind, value in residue:
        if kind == "commit?":
            if value in found:
                failures.append(f"{name}:{number}: commit {value}")
        else:
            failures.append(f"{name}:{number}: {kind} {value}")
    return failures


def main() -> int:
    names = tracked_markdown()
    failures = check(names)
    for failure in failures:
        print(f"docs: {failure}", file=sys.stderr)
    print(f"docs: {len(names)} files, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
