"""P7.1: production Rust code never branches on an error's free-form label.

`Error.field` names what failed for a reader of the error; the typed
`ErrorCode` is what code decides on. Test code may assert on the label.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# Comparing, matching or inspecting `.field` of an error value.
BRANCH = re.compile(
    r"\b(?:e|err|error|refused|rejected|failure)\.field\s*(?:==|!=)"
    r"|\bmatch\s+(?:&?\s*)?(?:e|err|error)\.field\b"
    r"|\b(?:e|err|error)\.field\.(?:starts_with|ends_with|contains|as_str)\b"
)
TEST_MODULE = re.compile(r"^#\[cfg\(test\)\]\s*$")


def production_lines(path: Path):
    """The lines of `path` before its trailing `#[cfg(test)]` module."""
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if TEST_MODULE.match(line):
            return
        yield number, line


def violations(root: Path):
    found = []
    for path in sorted(root.glob("crates/*/src/**/*.rs")):
        relative = path.relative_to(root).as_posix()
        if path.name in {"tests.rs"} or path.name.endswith("_tests.rs") or "/tests/" in relative:
            continue
        for number, line in production_lines(path):
            if BRANCH.search(line):
                found.append(f"{relative}:{number}: {line.strip()}")
    return found


class ErrorFieldControlFlowTests(unittest.TestCase):
    def test_no_production_code_branches_on_the_error_label(self):
        self.assertEqual(violations(ROOT), [])

    def test_the_pattern_finds_the_forms_it_forbids(self):
        for line in [
            'if error.field == "x" {',
            "match e.field {",
            'err.field.starts_with("bgp_")',
            'refused.field != "y"',
        ]:
            self.assertTrue(BRANCH.search(line), line)
        for line in [
            'Error::new(ErrorCode::Usage, 0, "field", "x")',
            "error.code == ErrorCode::LimitExceeded",
            "self.field == other",
        ]:
            self.assertFalse(BRANCH.search(line), line)


if __name__ == "__main__":
    unittest.main()
