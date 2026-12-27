"""The runner of the test modules fails if one of them fails, and says which and why."""

import contextlib
import io
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import check, run_tests

GOOD = """
import unittest
class T(unittest.TestCase):
    def test_a(self): pass
    def test_b(self): self.skipTest("no")
"""


class RunTests(unittest.TestCase):
    def run_with(self, jobs=4, seconds=None, **modules):
        """Run small modules that are written for this, and return the answer and the text."""
        # Long names of folders must not take the room of what matters.
        folder = tempfile.TemporaryDirectory(prefix="long-" * 40)
        with folder as root, patch.object(run_tests, "ROOT", Path(root)):
            for name, text in modules.items():
                (Path(root) / f"{name}.py").write_text(text, encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as shown:
                passed = run_tests.run(list(modules), jobs, seconds)
        return passed, shown.getvalue()

    def test_all_pass(self):
        passed, shown = self.run_with(one=GOOD, two=GOOD)
        self.assertTrue(passed)
        self.assertTrue(
            shown.endswith("\n4 tests in 2 modules, 2 skipped in one, two\nFailed: none\n"), shown
        )

    def test_each_way_to_fail(self):
        failing = GOOD + "    def test_c(self): self.assertEqual('left', 'right')\n"
        for name, text, reason in (
            ("assertion", failing, "'left' != 'right'"),
            ("broken", "import does_not_exist\n", "does_not_exist"),
            ("empty", "", "no test ran"),
            # What it says about itself does not count.
            ("ended", "import os\nprint('OK')\nos._exit(0)\n", "status 0"),
            ("killed", "import os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n", "status -9"),
            ("endless", "while True:\n    print('x' * 100_000)\n", "8 MiB of output"),
        ):
            with self.subTest(name):
                passed, shown = self.run_with(**{"one": GOOD, name: text, "two": GOOD})
                self.assertFalse(passed)
                # As soon as it has ended, and at the end again, which is what the gate shows.
                self.assertEqual(shown.count(f"===== {name}: "), 2)
                self.assertIn(reason, shown[-3000:])
                self.assertTrue(shown.endswith(f"\nFailed: {name}\n"), shown[-3000:])

    def test_a_module_that_does_not_end_is_named_with_the_place(self):
        hangs = """
import threading, unittest
class T(unittest.TestCase):
    def test_that_waits(self): threading.Event().wait()
"""
        # What it started holds the other end of its output.
        leaves = "import subprocess\nsubprocess.Popen(['sleep', '60'])\n" + GOOD
        began = time.monotonic()
        passed, shown = self.run_with(2, 5, leaves=leaves, hangs=hangs)
        self.assertLess(time.monotonic() - began, 40)
        self.assertFalse(passed)
        self.assertRegex(shown, r"(?m)^ok .* leaves$")
        for part in (shown[: shown.index("2 tests in")], shown[-3000:]):
            self.assertIn("===== hangs: stopped: 5 seconds are over =====", part)
            self.assertIn("in test_that_waits", part)
        many = {f"hangs_{number}": hangs for number in range(8)}
        passed, shown = self.run_with(8, 5, **many)
        self.assertFalse(passed)
        self.assertEqual(shown[-3000:].count("in test_that_waits"), 8, shown[-3000:])
        passed, shown = self.run_with(1, 1, a=hangs, b=hangs, c=hangs)
        self.assertFalse(passed)
        self.assertRegex(shown, r"\nNot started: 2 modules\nFailed: [abc]\n$")

    def test_nothing_is_begun_after_an_interruption(self):
        touch = "import pathlib\npathlib.Path(__file__ + '.begun').touch()\n" + GOOD
        with tempfile.TemporaryDirectory() as root, patch.object(run_tests, "ROOT", Path(root)):
            for name in "abcdef":
                (Path(root) / f"{name}.py").write_text(touch, encoding="utf-8")
            with patch.object(run_tests, "as_completed", side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    run_tests.run(list("abcdef"), 1)
            self.assertLessEqual(len(list(Path(root).glob("*.begun"))), 1)

    def test_they_run_at_the_same_time_and_no_more_than_asked_for(self):
        # Each waits until the other has begun.
        wait = """
import pathlib, time, unittest
class T(unittest.TestCase):
    def test_a(self):
        pathlib.Path(__file__ + ".begun").touch()
        limit = time.monotonic() + {limit}
        here = pathlib.Path(__file__).parent
        while len(list(here.glob("*.begun"))) < 2 and time.monotonic() < limit:
            time.sleep(0.01)
        self.assertEqual(len(list(here.glob("*.begun"))), 2)
"""
        self.assertTrue(self.run_with(2, one=wait.format(limit=60), two=wait.format(limit=60))[0])
        passed, shown = self.run_with(1, one=wait.format(limit=0.1), two=wait.format(limit=0.1))
        self.assertFalse(passed)
        # The second one still finds what the first one left.
        self.assertRegex(shown, r"(?m)^ok .*  (one|two)$")
        self.assertRegex(shown, r"\nFailed: (one|two)\n$")

    def test_the_gate_runs_every_module_once(self):
        there = {f"tools.tests.{path.stem}" for path in Path(__file__).parent.glob("test_*.py")}
        chosen = [
            name
            for research in (False, True)
            for name in check.python_tests(research=research, seconds=1)
            if name.startswith("tools.tests.")
        ]
        self.assertEqual(sorted(chosen), sorted(there))

    def test_the_runner_ends_before_the_gate_does(self):
        gates = {gate.name: gate for gate in check.GATES}
        for name in ("script-tests", "research-tests"):
            ((command, _),) = gates[name].steps(None)
            seconds = int(command[command.index("--seconds") + 1])
            self.assertGreaterEqual(gates[name].timeout - seconds, 10 * run_tests.GRACE)


if __name__ == "__main__":
    unittest.main()
