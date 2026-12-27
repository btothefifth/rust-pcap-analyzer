"""The process of a run, with everything that it started."""

import os
import signal
import subprocess
import sys
import threading
import time


class RunProcess:
    """A process in a group of its own, if the system has such groups. Once it has ended, the
    others of its group are stopped. Only then can the system give its number, which is that of
    the group, to somebody else. Where nobody can see the end of a process without taking note of
    it, the number can be free just before that, but only if no other is left in the group."""

    def __init__(self, process):
        self.process, self.pid = process, process.pid
        self.lock = threading.Lock()
        self.empty = os.name != "posix"

    @property
    def returncode(self):
        return self.process.returncode

    def _ended(self):
        """Whether it has ended, where possible without taking note of it."""
        if not hasattr(os, "waitid"):
            return self.process.poll() is not None
        try:
            how = os.WEXITED | os.WNOWAIT | os.WNOHANG
            return os.waitid(os.P_PID, self.pid, how) is not None
        except ChildProcessError:
            return True

    def poll(self):
        with self.lock:
            if self.returncode is None and self._ended():
                if not self.empty:
                    self._signal(signal.SIGKILL)
                self.process.wait()
        return self.returncode

    def wait(self, timeout=None):
        if timeout is None and hasattr(os, "waitid"):
            try:
                os.waitid(os.P_PID, self.pid, os.WEXITED | os.WNOWAIT)
            except ChildProcessError:
                pass
        end = time.monotonic() + (timeout or 0)
        while self.poll() is None:
            if timeout is not None and time.monotonic() >= end:
                raise subprocess.TimeoutExpired(self.process.args, timeout)
            time.sleep(0.05 if timeout is None else 0.005)
        return self.returncode

    def _signal(self, number):
        try:
            os.killpg(self.pid, number)
        except (ProcessLookupError, PermissionError):
            pass  # `cleared` says whether something is left.

    def stop(self):
        """Ask for its end."""
        with self.lock:
            if self.returncode is not None:
                return
            if os.name == "posix":
                self._signal(signal.SIGTERM)
                return
            try:
                self.process.send_signal(signal.CTRL_BREAK_EVENT)
            except OSError:
                self.process.terminate()

    def kill(self):
        with self.lock:
            if self.returncode is not None:
                return
            if os.name == "posix":
                self._signal(signal.SIGKILL)
            else:
                self.process.kill()

    def cleared(self, seconds=2):
        """Whether nothing of it is left, or not after this time. What was killed writes nothing
        more, except what the system is writing for it right now."""
        end = time.monotonic() + seconds
        while not self.empty:
            if self.poll() is None:
                return False
            try:
                os.killpg(self.pid, 0)
            except ProcessLookupError:
                self.empty = True
            except PermissionError:
                # It also says so when only processes are left that have ended.
                self.empty = sys.platform == "darwin"
            if not self.empty:
                if time.monotonic() >= end:
                    return False
                time.sleep(0.005)
        return self.poll() is not None
