"""Follow a recorder: import each file it finishes, and decode it if the description asks."""

import argparse
import signal
import sys
import threading
import traceback
from pathlib import Path

from .investigation import helpers
from .investigation.common import Problem, canonical
from .resources import publish_state
from .storage import DISK_BUDGET, StorageDenied, WorkspaceBusy, ownership, private_files
from .workspace import Workspace

INTERVAL = 2.0
# After an error that concerns the workspace, such as a full disk, wait longer each time.
LONGEST = 60.0


def _failed(problem):
    return dict(condition="failing", error=problem.as_dict(), more=False, done=[], seconds={})


class Loop:
    """Step after step until told to stop. `call` does one step and returns its report."""

    def __init__(self, call, path, *, interval=INTERVAL, tell=lambda report: None):
        self.call = call
        self.request = dict(path=path)
        self.interval = interval
        self.tell = tell
        self.stopped = threading.Event()

    def once(self):
        """Return how long to wait before the next step."""
        try:
            report = self.call(self.request)
        except Problem as problem:
            if problem.code in ("workspace_busy", "import_cancelled"):
                # The end of the program cancels a step. That is no failure of the recorder.
                return 0.2
            if problem.code == "workspace_closing":
                self.stopped.set()
                return 0
            report = _failed(problem)
        except Exception as error:
            # Whoever watches must learn of a mistake in the program too, and a thread that
            # ends says nothing.
            traceback.print_exc()
            report = _failed(
                Problem("internal_error", "recorder", "report_defect", detail=type(error).__name__)
            )
        self.tell(report)
        if report["error"]:
            self.pause = min(LONGEST, 2 * self.pause)
        else:
            self.pause = self.interval
        moved = report["done"] or "decode" in report["seconds"] if report["more"] else False
        # Even then let somebody else have a turn.
        return 0.02 if moved else self.pause

    def run(self):
        self.pause = self.interval
        while not self.stopped.is_set():
            self.stopped.wait(self.once())


class Teller:
    """Print what happened as one line of JSON, and keep the last report in a file."""

    def __init__(self, status, out):
        self.status, self.out = status, out
        self.last = None

    def __call__(self, report):
        if self.status is not None:
            try:
                publish_state(self.status, report, maximum=1 << 20)
            except OSError as error:
                # The disk that is full can be the one with this file. Its age then tells.
                sys.stderr.write(f"status file: {error}\n")
        short = {k: report.get(k) for k in ("condition", "error", "stopped_by", "done")}
        if report["done"] or short != self.last:
            self.out.write(canonical(short | dict(pending=report.get("pending"))) + b"\n")
            self.out.flush()
        self.last = short


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("workspace", "capture-root", "bin-dir"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--disk-bytes", type=int, default=DISK_BUDGET)
    parser.add_argument("--interval", type=float, default=INTERVAL, help="seconds between looks")
    parser.add_argument("--status-file", type=Path, help="keep the last report here")
    helpers.option(parser)
    parser.add_argument("--once", action="store_true", help="stop when nothing is left to do")
    parser.add_argument("recorder", help="the description, relative to the capture root")
    options = parser.parse_args()
    if not 0.1 <= options.interval <= 3600:
        parser.error("--interval takes 0.1 to 3600 seconds")
    try:
        workspace = Workspace(
            options.workspace,
            options.capture_root,
            options.bin_dir,
            max_bytes=options.disk_bytes,
            decoders=options.decoders,
        )
        private_files()
        with ownership(workspace.budget.root) as owner:
            workspace.recover(owner)
            loop = Loop(workspace.follow, options.recorder, interval=options.interval)
            loop.tell = tell = Teller(options.status_file, sys.stdout.buffer)

            def stop(*_):
                loop.stopped.set()
                # A step in progress ends without publishing anything half done.
                workspace.shutdown()

            for name in ("SIGINT", "SIGTERM"):
                signal.signal(getattr(signal, name), stop)
            if options.once:
                loop.tell = lambda report: (tell(report), report["more"] or loop.stopped.set())
            loop.run()
            workspace.close()
        return 1 if tell.last and tell.last["error"] else 0
    except Problem as problem:
        failure = problem
    except WorkspaceBusy as busy:
        failure = Problem("workspace_busy", "workspace", "close_owner", detail=str(busy))
    except StorageDenied as denied:
        failure = Problem("workspace_denied", "workspace", "inspect_workspace", detail=str(denied))
    sys.stderr.buffer.write(canonical(failure.as_dict()) + b"\n")
    return 1


if __name__ == "__main__":
    sys.exit(main())
