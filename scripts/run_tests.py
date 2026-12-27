"""Run test modules side by side, each in a process of its own.

    python3 -m scripts.run_tests tools.tests.test_cli tools.tests.test_api

One line for each module that passed. The output of another one comes as soon as it has ended, and
its last lines again at the end, where the gate looks for them. Exit status is 0 only if every
module ran a test and none failed.
"""

from __future__ import annotations

import argparse
import faulthandler
import json
import os
import re
import select
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# More at a time need more memory and disk, and the longest module takes its time anyway.
MOST = 8
MAX_OUTPUT = 8 << 20
LAST = 2000  # What the end repeats of all failed modules together.
GRACE = 3  # Seconds between asking a module to end and making it.


@dataclass(frozen=True)
class Outcome:
    module: str
    seconds: float
    # Why it did not get to its end, if it did not.
    broke_off: str | None
    output: str
    tests: int = 0
    skipped: int = 0
    successful: bool = False

    @property
    def passed(self):
        return self.successful and self.tests + self.skipped > 0

    @property
    def reason(self):
        return self.broke_off or ("failed" if self.tests + self.skipped else "no test ran")


class Runner:
    def __init__(self):
        self.lock = threading.Lock()
        self.running = {}
        # Why no module may go on, once that is so.
        self.stopped = None

    def stop(self, why):
        """Begin no other module and end those that run. Each says where it was."""
        with self.lock:
            self.stopped = self.stopped or why
            running = list(self.running.values())
        limit = time.monotonic() + GRACE
        for process in running:
            process.terminate()
        while any(process.poll() is None for process in running) and time.monotonic() < limit:
            time.sleep(0.05)
        for process in running:
            process.kill()

    def _begin(self, module, report):
        with self.lock:
            if self.stopped:
                return None
            # In the same process group as this program, so that whoever stops it stops them all.
            process = subprocess.Popen(
                [sys.executable, __file__, "--report", report, module],
                cwd=ROOT,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            self.running[module] = process
            return process

    @staticmethod
    def _output(process):
        """What it writes until it ends. A program that it started and left behind may have the
        other end of the pipe for longer."""
        output, ended = bytearray(), False
        with process.stdout as stream:
            while len(output) <= MAX_OUTPUT:
                if select.select([stream], [], [], 0 if ended else 0.05)[0]:
                    part = os.read(stream.fileno(), 1 << 16)
                    if not part:
                        break
                    output += part
                elif ended:
                    break
                else:
                    ended = process.poll() is not None
        return output

    def one(self, module):
        """Run a module, or return None if that is no longer wanted."""
        started = time.monotonic()
        with tempfile.TemporaryDirectory() as folder:
            report = Path(folder) / "report"
            process = self._begin(module, str(report))
            if process is None:
                return None
            output = self._output(process)
            if len(output) > MAX_OUTPUT:
                process.kill()
            status = process.wait()
            with self.lock:
                del self.running[module]
            why, told = None, {}
            if len(output) > MAX_OUTPUT:
                why = f"stopped after more than {MAX_OUTPUT >> 20} MiB of output"
            elif status == 0:
                try:
                    told = json.loads(report.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    why = "ended with status 0 before its last test"
            else:
                why = f"stopped: {self.stopped}" if self.stopped else f"ended with status {status}"
        text = output[:MAX_OUTPUT].decode("utf-8", errors="replace")
        return Outcome(module, time.monotonic() - started, why, text, **told)


def _processors():
    """Those that this program may use, which can be fewer than the computer has."""
    if hasattr(os, "sched_getaffinity"):
        return len(os.sched_getaffinity(0))
    return os.cpu_count() or 1


def _size(module):
    path = ROOT / (module.replace(".", "/") + ".py")
    return path.stat().st_size if path.is_file() else 0


def _title(outcome):
    return f"\n===== {outcome.module}: {outcome.reason} ====="


def _end(output, room):
    """The last of the output. If that is where the module was, the innermost place comes first,
    without the folders. Those of an installation can be so long that nothing else has room."""
    _, found, place = output.rpartition("(most recent call first):\n")
    place = re.sub(r'(?m)^(  File ").*/', r"\1", place)
    return place[:room] if found else output[-room:]


def run(modules, jobs, seconds=None):
    """Run them all, the longest texts first because they usually take longest."""
    runner, outcomes = Runner(), []
    late = threading.Timer(seconds or 0, runner.stop, [f"{seconds} seconds are over"])
    late.daemon = True
    if seconds is not None:
        late.start()
    pool = ThreadPoolExecutor(jobs)
    try:
        ordered = sorted(modules, key=_size, reverse=True)
        for each in as_completed([pool.submit(runner.one, name) for name in ordered]):
            if (outcome := each.result()) is None:
                continue
            outcomes.append(outcome)
            word = "ok" if outcome.passed else "FAILED"
            line = f"{word:<7}{outcome.seconds:7.1f} s {outcome.tests:>5} tests  {outcome.module}"
            print(line, flush=True)
            if not outcome.passed:
                # Now, because whoever runs this may stop it before the end.
                print(_title(outcome), outcome.output, sep="\n", flush=True)
    finally:
        late.cancel()
        # Also if a person interrupts this: begin nothing more and leave nothing behind.
        runner.stop("the runner ends")
        pool.shutdown(cancel_futures=True)
    return _summary(modules, outcomes)


def _summary(modules, outcomes):
    failed = sorted((each for each in outcomes if not each.passed), key=lambda each: each.module)
    for outcome in failed:
        print(_title(outcome), _end(outcome.output, LAST // len(failed)), sep="\n")
    where = ", ".join(sorted(each.module for each in outcomes if each.skipped))
    skipped = sum(each.skipped for each in outcomes)
    print(
        f"\n{sum(each.tests for each in outcomes)} tests in {len(outcomes)} modules, "
        f"{skipped} skipped" + (f" in {where}" if where else "")
    )
    missing = len(modules) - len(outcomes)
    if missing:
        print(f"Not started: {missing} modules")
    print("Failed: " + (", ".join(each.module for each in failed) or "none"), flush=True)
    return not failed and not missing


def _report(module, path):
    """Run one module here and write down what came of it, which its output need not say."""
    # As `python3 -m unittest` does it, not the folder of this file.
    sys.path[0] = os.getcwd()
    # Say where it was if it has to end.
    faulthandler.register(signal.SIGTERM, chain=True)
    result = unittest.main(module=None, argv=["python3 -m unittest", module], exit=False).result
    told = dict(
        tests=result.testsRun, skipped=len(result.skipped), successful=result.wasSuccessful()
    )
    Path(path).write_text(json.dumps(told), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("modules", nargs="+", metavar="module")
    parser.add_argument(
        "--jobs",
        type=int,
        default=min(_processors(), MOST),
        help=f"modules at a time (default: one for each processor, at most {MOST})",
    )
    parser.add_argument(
        "--seconds", type=int, help="end after this time and say where each module was"
    )
    parser.add_argument("--report", help=argparse.SUPPRESS)
    arguments = parser.parse_args()
    if arguments.report:
        _report(*arguments.modules, arguments.report)
        return 0
    if arguments.jobs < 1 or (arguments.seconds or 1) < 1:
        parser.error("--jobs and --seconds must be at least 1")
    return 0 if run(arguments.modules, arguments.jobs, arguments.seconds) else 1


if __name__ == "__main__":
    sys.exit(main())
