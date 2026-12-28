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
protocol bytes in examples are not mistaken for one. Links are inline links and
reference definitions outside fenced blocks and inline code; a fragment naming
a Markdown heading must match one.

The list of open points has to agree with its record (`scripts/outstanding.py`).
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

from scripts import outstanding

ROOT = Path(__file__).resolve().parents[1]

# Where dated history is kept on purpose: directories (by prefix) and files
# (exactly). AGENTS.md holds the owner's operating constraints, dated where
# they changed.
HISTORY_DIRECTORIES = ("docs/archive/", "docs/adr/")
HISTORY_FILES = ("CHANGELOG.md", "AGENTS.md")
# Archived documents describe past trees; their links named files that have
# since moved, and they keep their original bytes.
UNCHECKED_LINKS = ("docs/archive/",)

LINK = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
# A reference definition: `[label]: target "title"`.
REFERENCE = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*<?([^\s>]+)")
CODE_SPAN = re.compile(r"(`+).*?\1")
DATE = re.compile(r"(?<![0-9])20[0-9]{2}-[01][0-9]-[0-3][0-9](?![0-9])")
PULL = re.compile(r"\bPR ?#?[0-9]+\b|/pull/[0-9]+\b|\bpull request #[0-9]+\b", re.IGNORECASE)
HEX = re.compile(r"(?<![0-9A-Za-z_])[0-9a-fA-F]{7,40}(?![0-9A-Za-z_])")
HEADING = re.compile(r"^\s{0,3}#{1,6}\s+(.*?)\s*#*\s*$")
EXPLICIT_ANCHOR = re.compile(r"<a\s+(?:id|name)=\"([^\"]+)\"")
FENCE = re.compile(r"^\s{0,3}(`{3,}|~{3,})(.*)$")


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


def history(name: str) -> bool:
    return name.startswith(HISTORY_DIRECTORIES) or name in HISTORY_FILES


def anchors(path: Path) -> set[str]:
    """The fragment names GitHub gives a Markdown file's headings, plus any
    explicit `<a id>` anchors."""
    found: set[str] = set()
    counts: dict[str, int] = {}
    fence = ""
    for line in path.read_text(encoding="utf-8").splitlines():
        opened = FENCE.match(line)
        if opened:
            run, rest = opened.groups()
            if not fence:
                fence = run
            elif run[0] == fence[0] and len(run) >= len(fence) and not rest.strip():
                fence = ""
            continue
        if fence:
            continue
        found.update(EXPLICIT_ANCHOR.findall(line))
        heading = HEADING.match(line)
        if not heading:
            continue
        text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", heading.group(1))
        slug = re.sub(r"[^\w\- ]", "", text.lower()).replace(" ", "-")
        seen = counts.get(slug, 0)
        counts[slug] = seen + 1
        found.add(slug if seen == 0 else f"{slug}-{seen}")
    return found


def link_target(source: str, target: str) -> Path | None:
    """The file a relative link names, or None for a link the gate does not
    resolve (a URL, a mail address or an in-page anchor)."""
    path = target.split("#", 1)[0]
    # A `file.rs:42` link names a line of a file; strip the line before
    # deciding whether the rest is a URL scheme.
    path = re.sub(r":[0-9]+(?:-[0-9]+)?$", "", path)
    if not path or re.match(r"^[a-z][a-z0-9+.-]*:", path):
        return None
    base = ROOT if path.startswith("/") else (ROOT / source).parent
    return (base / path.lstrip("/")).resolve()


def link_failure(source: str, target: str) -> str | None:
    """Why a link does not resolve, or None when it does (or is not checked)."""
    fragment = target.split("#", 1)[1] if "#" in target else None
    if target.startswith("#"):
        path = ROOT / source
    else:
        path = link_target(source, target)
        if path is None:
            return None
        if not path.exists():
            return "link target missing"
    if fragment and path.suffix == ".md" and path.is_file():
        if fragment not in anchors(path):
            return "link anchor missing"
    return None


def check(names: list[str]) -> list[str]:
    failures = []
    residue: list[tuple[str, int, str, str]] = []
    tokens: set[str] = set()
    for name in names:
        text = (ROOT / name).read_text(encoding="utf-8")
        dated = history(name)
        fence = ""  # the open fence's delimiter run, or "" outside a fence
        for number, line in enumerate(text.splitlines(), 1):
            opened = FENCE.match(line)
            if opened:
                run, rest = opened.groups()
                if not fence:
                    fence = run
                    continue
                # Only a run of the same character, at least as long, with
                # nothing after it, closes the fence.
                if run[0] == fence[0] and len(run) >= len(fence) and not rest.strip():
                    fence = ""
                    continue
            if not fence and not name.startswith(UNCHECKED_LINKS):
                prose = CODE_SPAN.sub("", line)
                for target in LINK.findall(prose) + REFERENCE.findall(prose):
                    failure = link_failure(name, target)
                    if failure:
                        failures.append(f"{name}:{number}: {failure}: {target}")
            if dated:
                continue
            for match in DATE.finditer(line):
                residue.append((name, number, "date", match.group()))
            for match in PULL.finditer(line):
                residue.append((name, number, "pull request", match.group()))
            for match in HEX.finditer(line):
                # Every candidate goes to git: an all-digit or all-letter
                # abbreviation is as much a commit as a mixed one.
                tokens.add(match.group())
                residue.append((name, number, "commit?", match.group()))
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
    record = json.loads(outstanding.RECORD.read_text(encoding="utf-8"))
    page = outstanding.PAGE.read_text(encoding="utf-8")
    failures += [f"{outstanding.PAGE.name}: {f}" for f in outstanding.failures(record, page)]
    for failure in failures:
        print(f"docs: {failure}", file=sys.stderr)
    print(f"docs: {len(names)} files, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
