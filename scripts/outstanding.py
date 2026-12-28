#!/usr/bin/env python3
"""The record behind docs/product/OUTSTANDING.md: how far each known fault or limit is.

    python3 -B -m scripts.outstanding            print it as a Markdown table
    python3 -B -m scripts.outstanding truth      only one step of the work

The page says what a person notices. The record says what was done, with the change and the test
that show it. An entry is solved once it is built and tested and nothing is `left`. Only then may
it leave the page. Its number stays in the record and is never given to another fault. The `docs`
gate checks both.
"""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RECORD = ROOT / "docs/product/outstanding.json"
PAGE = ROOT / "docs/product/OUTSTANDING.md"
STEPS = ("truth", "containment", "observers", "storage", "investigation", "acceptance")
STATES = ("implemented", "tested", "measured", "offline_qualified", "externally_qualified")
FIELDS = {
    "id",
    "title",
    "step",
    "priority",
    "needs",
    "offline_goal",
    "deferred",
    "evidence",
    "left",
}
ROW = re.compile(r"^\| ([A-Z][0-9]+) \|", re.MULTILINE)


def solved(entry):
    return entry["implemented"] and entry["tested"] and entry["left"] is None


def failures(record, page):
    """What is wrong with the record, or between it and the page."""
    found = []
    entries = record["entries"]
    names = [entry["id"] for entry in entries]
    found += [f"{name} is there twice" for name in sorted({n for n in names if names.count(n) > 1})]
    for entry in entries:
        name = entry["id"]
        if entry.keys() != FIELDS | set(STATES):
            found.append(f"{name} has other fields")
            continue
        if entry["step"] not in STEPS or entry["priority"] not in ("P0", "P1"):
            found.append(f"{name} has an unknown step or priority")
        if any(type(entry[state]) is not bool for state in (*STATES, "deferred")):
            found.append(f"{name} has a state that is not true or false")
        if any(entry[state] for state in STATES[1:]) and not entry["implemented"]:
            found.append(f"{name} was tested before it was built")
        if any(entry[state] for state in STATES) and not entry["evidence"]:
            found.append(f"{name} has no evidence")
        for one in entry["evidence"]:
            if one.keys() != {"pull_request", "commit", "check", "fixture"} or not (
                one["commit"] is None or re.fullmatch("[0-9a-f]{40}", one["commit"])
            ):
                found.append(f"{name} has evidence without a change and a check")
    listed = ROW.findall(page)
    still = {entry["id"] for entry in entries if not solved(entry)}
    found += [
        f"{name} is on the page and not open in the record" for name in listed if name not in still
    ]
    found += [f"{name} is open and not on the page" for name in sorted(still - set(listed))]
    return found


def table(record, step=None):
    yield (
        "| | What is open | Step | "
        + " | ".join(s.replace("_", " ") for s in STATES)
        + " | Changes |"
    )
    yield "|---|---|---|" + "---|" * (len(STATES) + 1)
    for entry in record["entries"]:
        if step in (None, entry["step"]):
            states = " | ".join("yes" if entry[state] else "" for state in STATES)
            changes = " ".join(f"#{one['pull_request']}" for one in entry["evidence"])
            where = "deferred" if entry["deferred"] else entry["step"]
            yield f"| {entry['id']} | {entry['title']} | {where} | {states} | {changes} |"


def main():
    record = json.loads(RECORD.read_text(encoding="utf-8"))
    step = sys.argv[1] if len(sys.argv) > 1 else None
    if step not in (None, *STEPS):
        sys.exit(f"the steps are {', '.join(STEPS)}")
    print("\n".join(table(record, step)))


if __name__ == "__main__":
    main()
