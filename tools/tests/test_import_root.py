"""The repository root is the only import root, and the entry points start from it."""

import subprocess
import sys
import unittest

from tools.tests import ROOT

IMPORT_EVERYTHING = """
import importlib, pathlib, sys
names = []
for package in ("scripts", "tools"):
    for path in sorted(pathlib.Path(package).rglob("*.py")):
        if path.name == "__main__.py" or "pcap-parser-oracle" in path.parts:
            continue
        parts = path.with_suffix("").parts
        names.append(".".join(parts[:-1] if parts[-1] == "__init__" else parts))
before = list(sys.path)
for name in names:
    importlib.import_module(name)
# scripts.check is the one module that may add the repository root when run by path.
added = [entry for entry in sys.path if entry not in before]
assert added in ([], [str(pathlib.Path.cwd())]), added
print(len(names))
"""

EVIDENCE_COMMANDS = ("index", "oracle", "corpus", "differential", "minimize", "benchmark")


def run(*arguments):
    return subprocess.run(
        [sys.executable, "-B", *arguments],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


class ImportRoot(unittest.TestCase):
    def test_every_module_imports_from_the_repository_root(self):
        done = run("-c", IMPORT_EVERYTHING)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertGreater(int(done.stdout), 40)

    def test_evidence_tool_starts_by_path_and_as_a_module(self):
        for start in (("tools/evidence_tool.py",), ("-m", "tools.evidence_tool")):
            for command in EVIDENCE_COMMANDS:
                with self.subTest(start=start, command=command):
                    done = run(*start, command, "--help")
                    self.assertEqual(done.returncode, 0, done.stderr)
                    self.assertIn("usage:", done.stdout)

    def test_the_gate_script_starts_by_path(self):
        done = run("scripts/check.py", "--list")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("script-tests", done.stdout)


if __name__ == "__main__":
    unittest.main()
