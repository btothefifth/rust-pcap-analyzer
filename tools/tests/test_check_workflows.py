"""The workflows gate: a hosted workflow that would not start is refused."""

import unittest

from scripts import check_workflows
from tools.tests import ROOT

VALID = """\
name: check
on: [push]
jobs:
  check:
    runs-on: ubuntu-22.04
    steps:
      - uses: actions/checkout@v4
      - run: 'python -m pip install --only-binary=:all: -r scripts/requirements-dev.txt'
"""


class CheckWorkflowsTests(unittest.TestCase):
    def test_the_tracked_workflows_start(self):
        names = check_workflows.tracked_workflows()
        self.assertIn(".github/workflows/ci.yml", names)
        for name in names:
            text = (ROOT / name).read_text(encoding="utf-8")
            self.assertEqual(check_workflows.problems(name, text), [], name)

    def test_clean_runner_seeds_the_separate_fuzz_lock_before_the_offline_gate(self):
        import yaml

        workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
        steps = workflow["jobs"]["check"]["steps"]
        commands = [step.get("run") for step in steps]
        self.assertLess(
            commands.index("cargo fetch --locked --manifest-path fuzz/Cargo.toml"),
            commands.index("python scripts/check.py full"),
        )

    def test_a_valid_workflow_passes(self):
        self.assertEqual(check_workflows.problems("w.yml", VALID), [])

    def test_an_unquoted_colon_space_in_a_command_is_refused_with_its_line(self):
        broken = VALID.replace(
            "- run: 'python -m pip install --only-binary=:all: -r scripts/requirements-dev.txt'",
            "- run: python -m pip install --only-binary=:all: -r scripts/requirements-dev.txt",
        )
        [problem] = check_workflows.problems("w.yml", broken)
        self.assertTrue(problem.startswith("w.yml:8:"), problem)
        self.assertIn("not valid YAML", problem)

    def test_structure_a_job_cannot_start_without_is_refused(self):
        cases = {
            "no `on` trigger": VALID.replace("on: [push]\n", ""),
            "no `runs-on`": VALID.replace("    runs-on: ubuntu-22.04\n", ""),
            "exactly one of `uses` and `run`": VALID.replace(
                "      - uses: actions/checkout@v4\n", "      - name: empty\n"
            ),
            "`run` is not a string": VALID + "      - run: [a, b]\n",
            "`jobs` is not a non-empty mapping": "name: x\non: [push]\njobs: {}\n",
        }
        for reason, text in cases.items():
            found = check_workflows.problems("w.yml", text)
            self.assertTrue(any(reason in problem for problem in found), (reason, found))


if __name__ == "__main__":
    unittest.main()
