#!/usr/bin/env python3
"""The `workflows` gate: every hosted workflow file parses, and has the shape
GitHub Actions needs to start a job.

    python3 -m scripts.check_workflows     (from the repository root)

Hosted CI only mirrors the local gate, but a workflow that does not parse never
starts a job, so it fails on every push without saying why in the job list.
This gate parses each tracked `.github/workflows/*.yml` or `*.yaml` file with
PyYAML (pinned in `scripts/requirements-dev.txt`) and checks the structure
GitHub needs before it runs anything: a trigger, a jobs mapping, and for each
job a runner and a list of steps, each step either `uses` an action or `run`s
a command string. It does not validate action inputs or expressions.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def tracked_workflows() -> list[str]:
    out = subprocess.run(
        ["git", "ls-files", "-z", "--", ".github/workflows/*.yml", ".github/workflows/*.yaml"],
        cwd=ROOT,
        check=True,
        capture_output=True,
    ).stdout
    return sorted(name for name in out.decode().split("\0") if name)


def problems(name: str, text: str) -> list[str]:
    """Why the workflow text `name` would not start, or [] when it would."""
    import yaml

    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        where = f"{name}:{mark.line + 1}:{mark.column + 1}" if mark else name
        reason = getattr(error, "problem", None) or str(error)
        return [f"{where}: not valid YAML: {reason}"]
    if not isinstance(document, dict):
        return [f"{name}: the top level is not a mapping"]
    found = []
    # YAML 1.1 reads a bare `on` key as the boolean true; GitHub reads it as `on`.
    if "on" not in document and True not in document:
        found.append(f"{name}: no `on` trigger")
    jobs = document.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        return [*found, f"{name}: `jobs` is not a non-empty mapping"]
    for job_name, job in jobs.items():
        where = f"{name}: job {job_name}"
        if not isinstance(job, dict):
            found.append(f"{where}: not a mapping")
            continue
        if "uses" in job:  # a reusable workflow call has no runner or steps
            continue
        if "runs-on" not in job:
            found.append(f"{where}: no `runs-on`")
        steps = job.get("steps")
        if not isinstance(steps, list) or not steps:
            found.append(f"{where}: `steps` is not a non-empty list")
            continue
        for number, step in enumerate(steps, 1):
            at = f"{where} step {number}"
            if not isinstance(step, dict):
                found.append(f"{at}: not a mapping")
            elif ("uses" in step) == ("run" in step):
                found.append(f"{at}: needs exactly one of `uses` and `run`")
            elif "run" in step and not isinstance(step["run"], str):
                found.append(f"{at}: `run` is not a string")
    return found


def main() -> int:
    try:
        import yaml  # noqa: F401
    except ImportError:
        print(
            "workflows: PyYAML is not installed; install scripts/requirements-dev.txt",
            file=sys.stderr,
        )
        return 1
    names = tracked_workflows()
    failures = []
    for name in names:
        failures.extend(problems(name, (ROOT / name).read_text(encoding="utf-8")))
    for failure in failures:
        print(f"workflows: {failure}", file=sys.stderr)
    print(f"workflows: {len(names)} files, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
