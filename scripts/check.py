#!/usr/bin/env python3
"""The one local gate for this repository.

    python3 scripts/check.py quick          # format, lint, debug tests, script tests
    python3 scripts/check.py research       # research tooling tests and catalog audit
    python3 scripts/check.py full           # everything a change must pass before it lands
    python3 scripts/check.py clippy golden  # named gates only
    python3 scripts/check.py --list

Every gate writes its log to out/check/<commit>[-dirty]/<gates>/<gate>.log and the run
writes summary.json beside them, where <gates> names the selection (`full`, `quick`,
`clippy+golden`). A rerun replaces only its own selection's receipts, and a run refuses
to start while another run writes them. out/ is ignored by git. Nothing is downloaded
or installed.
Exit status is 0 only when every selected gate passed.
"""

from __future__ import annotations

import argparse
import dataclasses
import fcntl
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import IO, Callable

ROOT = Path(__file__).resolve().parents[1]
# Every Python module is imported from the repository root as `scripts.…` or `tools.…`.
# This file is the one script that is started by path, so it adds the root itself.
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT))
from tools.owned_process import run as run_owned  # noqa: E402

PYTHON = sys.executable
CARGO_FLAGS = ["--locked", "--offline"]
PRODUCT = "pcap-evidence-product"
FEATURE_PROFILES = ("", "standard", "extensions", "industrial", "industrial-full", "binary")
MAX_LOG_BYTES = 64 * 1024 * 1024

# Shared test support. Any crate may use it as a dev-dependency and in no other way.
TESTKIT = "pcap-evidence-testkit"

# Crate -> crates it may depend on. A dependency outside this table, or any dependency
# that is not a workspace path, fails the `deps` gate.
# fmt: off
ALLOWED_DEPENDENCIES: dict[str, set[str]] = {
    TESTKIT: set(),
    "pcap-evidence-core": set(),
    "pcap-evidence-protocols": {"pcap-evidence-core"},
    "pcap-evidence": {"pcap-evidence-core", "pcap-evidence-protocols"},
    "pcap-evidence-stream": {"pcap-evidence-core", "pcap-evidence-protocols", "pcap-evidence"},
    "pcap-evidence-history": {"pcap-evidence-core", "pcap-evidence-protocols", "pcap-evidence"},
    "pcap-evidence-bgp": {"pcap-evidence-core"},
    "pcap-evidence-index": {"pcap-evidence-core", "pcap-evidence-protocols"},
    "pcap-evidence-export": {
        "pcap-evidence-core", "pcap-evidence-index", "pcap-evidence", "pcap-evidence-protocols",
    },
    "pcap-evidence-search": {"pcap-evidence-core", "pcap-evidence-index", "pcap-evidence-export"},
    "pcap-evidence-bundle": {
        "pcap-evidence-core", "pcap-evidence-index", "pcap-evidence-export", "pcap-evidence",
        "pcap-evidence-protocols",
    },
    "pcap-evidence-product": {
        "pcap-evidence-bundle",
        "pcap-evidence-core", "pcap-evidence-protocols", "pcap-evidence", "pcap-evidence-stream",
        "pcap-evidence-bgp",
    },
    "pcap-evidence-ffi": {"pcap-evidence"},
}
# fmt: on


@dataclasses.dataclass(frozen=True)
class Context:
    out: Path
    target: Path

    def binary(self, profile: str, name: str) -> str:
        return str(self.target / profile / name)


Command = list[str]
Step = tuple[Command, int]  # command and the exit status that means success


@dataclasses.dataclass(frozen=True)
class Gate:
    name: str
    tier: str  # "quick", "full" or "research"; `full` runs every tier
    steps: Callable[[Context], list[Step]]
    timeout: int = 900
    needs: tuple[str, ...] = ()
    after: Callable[[Context], str | None] | None = None  # returns a failure reason
    env: tuple[tuple[str, str], ...] = ()


def ok(*commands: Command) -> list[Step]:
    return [(command, 0) for command in commands]


def cargo(*arguments: str) -> Command:
    return ["cargo", *arguments]


def feature_steps(_: Context) -> list[Step]:
    steps: list[Step] = []
    for verb in ("check", "test"):
        for features in FEATURE_PROFILES:
            command = cargo(
                verb, "-p", PRODUCT, *CARGO_FLAGS, "--all-targets", "--no-default-features"
            )
            if features:
                command += ["--features", features]
            steps.append((command, 0))
    # Leave the complete binaries behind for the later gates and for the next desktop start.
    steps.append((cargo("build", "--workspace", *CARGO_FLAGS), 0))
    return steps


def script(name: str, *arguments: str) -> Command:
    """A module under scripts/, run from the repository root so that its imports resolve."""
    return [PYTHON, "-m", f"scripts.{name}", *arguments]


def ruff(*arguments: str) -> Command:
    """The pinned ruff from scripts/requirements-dev.txt: the local venv first, then PATH."""
    local = ROOT / ".local-tooling" / "venv" / "bin" / "ruff"
    return [str(local) if local.is_file() else "ruff", *arguments]


# Tests of the research tooling (tools/research). They run in the `research` tier, which
# `full` includes; `quick` leaves them out. Every other tools/tests module is a script test.
RESEARCH_TESTS = frozenset(
    {
        "test_bgp_bundle",
        "test_bgp_compare",
        "test_bgp_compare_fields",
        "test_mrtparse_adapter",
        "test_next_lifecycle",
        "test_product_research",
        "test_research_minimize",
        "test_research_pagination",
    }
)


def python_tests(*, research: bool, seconds: int) -> Command:
    """`seconds` is less than the time of the gate, which could not say which module hangs."""
    names = sorted(path.stem for path in (ROOT / "tools" / "tests").glob("test_*.py"))
    missing = RESEARCH_TESTS - set(names)
    if missing:
        raise SystemExit("RESEARCH_TESTS names missing modules: " + ", ".join(sorted(missing)))
    chosen = [name for name in names if (name in RESEARCH_TESTS) == research]
    return script(
        "run_tests", "--seconds", str(seconds), *(f"tools.tests.{name}" for name in chosen)
    )


# Every fixture generator. `--check` regenerates in memory and compares with the
# checked-in bytes; nothing is written. `history_stores` also runs the debug
# pcap-history binary that the `test` gate builds.
FIXTURE_GENERATORS = (
    "make_fixtures",
    "make_semantic_fixtures",
    "make_rotated_fixtures",
    "product_fixtures",
    "history_fixtures",
    "history_stores",
    "research_cases",
    "build_hardening_corpus",
)


def fixture_steps(_: Context) -> list[Step]:
    checks = [script(name, "--check") for name in FIXTURE_GENERATORS]
    return ok(*checks, script("reference_verify"))


# Every fuzz target is built without coverage instrumentation, with debug assertions and
# overflow checks, and runs once over each input of its checked-in corpus
# (fuzz/corpus.tar.gz, see scripts/fuzz_corpus.py).
FUZZ_FLAGS = "--cfg fuzzing -C debug-assertions -C overflow-checks"


def fuzz_replay_steps(context: Context) -> list[Step]:
    target = context.target / "fuzz"
    build = cargo(
        "build",
        "--release",
        "--manifest-path",
        "fuzz/Cargo.toml",
        "--target-dir",
        str(target),
        *CARGO_FLAGS,
    )
    replay = script(
        "fuzz_corpus",
        "replay",
        "--bin",
        str(target / "release"),
        "--scratch",
        str(context.out / "fuzz-corpus"),
    )
    return ok(build, replay)


def live_denial_steps(context: Context) -> list[Step]:
    binary = str(context.out / "capture-denied")
    compile_command = [
        "cc",
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-DPCAP_TEST_DENY_SOCKET",
        "crates/product/live/capture_linux.c",
        "-o",
        binary,
    ]
    run_command = [
        binary,
        "--allow-live-capture",
        "--interface",
        "test0",
        "--output",
        str(context.out / "must-not-exist.pcap"),
    ]
    return [(compile_command, 0), (run_command, 3)]


def live_denial_after(context: Context) -> str | None:
    if (context.out / "must-not-exist.pcap").exists():
        return "the denied capture still created its output file"
    return None


def dependency_check(context: Context) -> str | None:
    """Enforce the crate layering and the no-external-dependency rule."""
    done = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--no-deps", *CARGO_FLAGS],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if done.returncode != 0:
        return "cargo metadata failed: " + done.stderr.strip()[-400:]
    problems = []
    packages = json.loads(done.stdout)["packages"]
    for package in packages:
        allowed = ALLOWED_DEPENDENCIES.get(package["name"])
        if allowed is None:
            problems.append(f"{package['name']}: crate is not in ALLOWED_DEPENDENCIES")
            continue
        for dependency in package["dependencies"]:
            if dependency.get("path") is None:
                problems.append(f"{package['name']}: external dependency {dependency['name']}")
            elif dependency["name"] == TESTKIT:
                if dependency.get("kind") != "dev":
                    problems.append(f"{package['name']}: {TESTKIT} may only be a dev-dependency")
            elif dependency["name"] not in allowed:
                problems.append(f"{package['name']}: may not depend on {dependency['name']}")
    missing = set(ALLOWED_DEPENDENCIES) - {package["name"] for package in packages}
    problems += [
        f"{name}: listed in ALLOWED_DEPENDENCIES but not in the workspace"
        for name in sorted(missing)
    ]
    (context.out / "deps.log").write_text("\n".join(problems or ["ok"]) + "\n", encoding="utf-8")
    return "; ".join(problems) or None


# The gate table is laid out by hand, one gate per entry, so that it reads as a table.
# fmt: off
GATES: tuple[Gate, ...] = (
    Gate("fmt", "quick", lambda c: ok(cargo("fmt", "--all", "--check"))),
    Gate("deps", "quick", lambda c: [], after=dependency_check),
    Gate("clippy", "quick", lambda c: ok(
        cargo("clippy", "--workspace", "--all-targets", *CARGO_FLAGS, "--", "-D", "warnings"))),
    Gate("test", "quick", lambda c: ok(
        cargo("test", "--workspace", "--all-targets", *CARGO_FLAGS))),
    Gate("fixtures", "quick", fixture_steps, needs=("test",)),
    Gate("python-lint", "quick", lambda c: ok(ruff("format", "--check", "."), ruff("check", "."))),
    Gate("script-tests", "quick", lambda c: ok(python_tests(research=False, seconds=1740)),
         needs=("test",), timeout=1800),
    Gate("web-tests", "quick", lambda c: ok(
        ["node", "--test", *sorted(
            str(path.relative_to(ROOT)) for path in (ROOT / "desktop/web").glob("*.test.mjs"))])),
    Gate("golden", "quick", lambda c: ok([PYTHON, "scripts/golden.py", "--check"]),
         needs=("test",)),
    Gate("schemas", "quick", lambda c: ok(script("check_schemas")), needs=("test",)),
    Gate("docs", "quick", lambda c: ok(script("check_docs"))),
    Gate("workflows", "quick", lambda c: ok(script("check_workflows"))),
    Gate("doctest", "full", lambda c: ok(cargo("test", "--workspace", "--doc", *CARGO_FLAGS))),
    Gate("doc", "full", lambda c: ok(cargo("doc", "--workspace", "--no-deps", *CARGO_FLAGS)),
         env=(("RUSTDOCFLAGS", "-D warnings"),)),
    Gate("test-release", "full", lambda c: ok(
        cargo("test", "--workspace", "--all-targets", "--release", *CARGO_FLAGS)), timeout=2400),
    Gate("build-release", "full", lambda c: ok(
        cargo("build", "--workspace", "--all-targets", "--release", *CARGO_FLAGS)), timeout=2400),
    Gate("features", "full", feature_steps, timeout=2400),
    Gate("fuzz-replay", "full", fuzz_replay_steps, env=(("RUSTFLAGS", FUZZ_FLAGS),)),
    Gate("demo", "full", lambda c: ok(
        script("demo", "--bin", str(c.target / "debug"))), needs=("test",)),
    Gate("bench", "full", lambda c: ok(
        script("bench", "check", "--bin", str(c.target / "release"), "--scratch",
               str(c.out / "bench"))), needs=("build-release",)),
    Gate("cli", "full", lambda c: ok(
        script("check_cli", "--binary", c.binary("debug", "pcap-evidence")),
        script("check_hardening_cli", "--binary",
               c.binary("debug", "pcap-evidence"))), needs=("test",)),
    Gate("semantic-cases", "full", lambda c: ok(
        script("semantic_case_runner", "--probe",
               c.binary("release", "examples/semantic_probe"), "--output",
               str(c.out / "semantic-cases.json")),
        script("check_research_probes", "--binary",
               c.binary("release", "examples/research_probe"))), needs=("build-release",)),
    Gate("output-parity", "full", lambda c: ok(
        script("validate_semantic_product", "--binary",
               c.binary("release", "pcap-product"), "--output-dir", str(c.out / "output-parity"))),
         needs=("build-release",)),
    Gate("research-tests", "research", lambda c: ok(python_tests(research=True, seconds=840))),
    Gate("research-audit", "research", lambda c: ok(
        [PYTHON, "-m", "tools.research", "audit", "--root", str(ROOT)])),
    Gate("linked-abi", "full", lambda c: ok(
        script("check_linked_abi", "--output", str(c.out / "linked-abi"),
               "--library", c.binary("release", "libpcap_evidence_ffi.so"))),
         needs=("build-release",)),
    Gate("live-denial", "full", live_denial_steps, after=live_denial_after),
    Gate("mutation", "full", lambda c: ok(script("mutation_check")), timeout=1800),
)
# fmt: on


def claim_receipts(commit: Path, requested: list[str]) -> tuple[Path, IO[str]]:
    """The receipt directory for `requested` gates under `commit`, emptied and held.

    The returned lock file holds the directory until it is closed or the process ends.
    Another run of the same selection meanwhile is refused instead of deleting receipts
    that are still being written.
    """
    selection = "+".join(requested)
    commit.mkdir(parents=True, exist_ok=True)
    lock = (commit / (selection + ".lock")).open("w", encoding="utf-8")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lock.close()
        raise SystemExit(f"another check run is writing {commit / selection}") from None
    out = commit / selection
    if out.exists():
        shutil.rmtree(out)
    out.mkdir()
    return out, lock


def run_directory() -> Path:
    def git(*arguments: str) -> str:
        return subprocess.run(
            ["git", *arguments], cwd=ROOT, capture_output=True, text=True, check=False
        ).stdout.strip()

    commit = git("rev-parse", "--short=12", "HEAD") or "unknown"
    dirty = "-dirty" if git("status", "--porcelain") else ""
    return ROOT / "out" / "check" / (commit + dirty)


def run_gate(gate: Gate, context: Context, environment: dict[str, str]) -> dict:
    started = time.monotonic()
    row: dict = {"gate": gate.name, "status": "PASS"}
    log_path = context.out / (gate.name + ".log")
    gate_environment = dict(environment, **dict(gate.env))
    steps = gate.steps(context)
    if steps:
        with log_path.open("wb") as log:
            for command, expected in steps:
                log.write(("$ " + " ".join(command) + "\n").encode())
                log.flush()
                try:
                    result = run_owned(
                        command,
                        cwd=ROOT,
                        env=gate_environment,
                        stdout=log,
                        stderr=log,
                        timeout=gate.timeout,
                        max_output_bytes=MAX_LOG_BYTES,
                    )
                except FileNotFoundError as error:
                    row.update(status="FAIL", reason=f"cannot run {command[0]}: {error}")
                    break
                if result.reason or result.returncode != expected:
                    row.update(
                        status="FAIL",
                        command=command,
                        returncode=result.returncode,
                        reason=result.reason or f"exit {result.returncode}, expected {expected}",
                    )
                    break
        row["log"] = log_path.name
    if row["status"] == "PASS" and gate.after:
        reason = gate.after(context)
        if reason:
            row.update(status="FAIL", reason=reason)
    row["seconds"] = round(time.monotonic() - started, 1)
    return row


def tail(path: Path, limit: int = 3000) -> str:
    with path.open("rb") as handle:
        handle.seek(max(0, path.stat().st_size - limit))
        return handle.read().decode("utf-8", errors="replace")


def select(names: list[str]) -> list[Gate]:
    by_name = {gate.name: gate for gate in GATES}
    chosen: list[str] = []
    for name in names:
        if name == "quick":
            chosen += [gate.name for gate in GATES if gate.tier == "quick"]
        elif name == "research":
            chosen += [gate.name for gate in GATES if gate.tier == "research"]
        elif name == "full":
            chosen += [gate.name for gate in GATES]
        elif name in by_name:
            chosen.append(name)
        else:
            raise SystemExit(f"unknown gate or tier: {name} (see --list)")
    return [gate for gate in GATES if gate.name in set(chosen)]


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "gates", nargs="*", default=["quick"], help="quick, research, full or gate names"
    )
    parser.add_argument("--list", action="store_true", help="print the gate table and exit")
    parser.add_argument("--fail-fast", action="store_true", help="stop at the first failure")
    arguments = parser.parse_args()
    if arguments.list:
        for gate in GATES:
            print(f"{gate.name:<16}{gate.tier}")
        return 0

    selected = select(arguments.gates)
    out, _held = claim_receipts(run_directory(), arguments.gates)
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    context = Context(out=out, target=target if target.is_absolute() else ROOT / target)
    environment = dict(
        os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONHASHSEED="0", CARGO_TERM_COLOR="never"
    )

    rows: list[dict] = []
    failed: set[str] = set()
    names = {gate.name for gate in selected}
    for gate in selected:
        blocking = [need for need in gate.needs if need in failed]
        if blocking:
            row = {"gate": gate.name, "status": "SKIPPED", "reason": "needs " + ", ".join(blocking)}
        else:
            missing = [need for need in gate.needs if need not in names]
            if missing:
                print(f"note: {gate.name} uses build output from: {', '.join(missing)}")
            print(f"{gate.name} ...", flush=True)
            row = run_gate(gate, context, environment)
        rows.append(row)
        if row["status"] != "PASS":
            failed.add(gate.name)
        print(
            f"  {row['status']} {gate.name}"
            + (f" ({row['seconds']}s)" if "seconds" in row else "")
            + (f": {row['reason']}" if "reason" in row else ""),
            flush=True,
        )
        if row["status"] == "FAIL" and "log" in row:
            print(tail(out / row["log"]))
        if failed and arguments.fail_fast:
            break

    status = "FAIL" if failed else "PASS"
    summary = {
        "schema": "pcap-evidence.check.v1",
        "status": status,
        "gates": rows,
        "requested": arguments.gates,
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(
        f"{status}: {len(rows) - len(failed)}/{len(rows)} gates passed; receipts in "
        f"{out.relative_to(ROOT)}"
    )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
