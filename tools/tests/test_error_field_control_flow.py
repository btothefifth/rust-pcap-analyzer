"""P7.1: production Rust code never branches on an error's free-form label.

`Error.field` names what failed for a reader of the error; the typed
`ErrorCode` is what code decides on. Test code may assert on the label.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# Comparing, matching or inspecting `.field` of an error value.
# Whitespace includes line breaks: the pattern runs over whole production text.
BRANCH = re.compile(
    r"\b(?:e|err|error|refused|rejected|failure)\.field\s*(?:==|!=)"
    r"|\bmatch\s+(?:&\s*)?(?:e|err|error|refused|rejected|failure)\.field\b"
    r"|\bmatches!\s*\(\s*(?:&\s*)?(?:e|err|error|refused|rejected|failure)\.field\b"
    r"|\b(?:e|err|error)\.field\.(?:starts_with|ends_with|contains|as_str)\b"
)
TEST_ITEM = re.compile(r"^\s*#\[cfg\(test\)\]\s*$")
# String and char literals and line comments, whose braces do not delimit items.
OPAQUE = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])\'|//.*')


def production_lines(text: str):
    """The lines of `text` outside every `#[cfg(test)]` item: the item after the
    attribute ends at its closing brace, or at its `;` when it has no body, and
    scanning resumes after it."""
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        if not TEST_ITEM.match(lines[index]):
            yield index + 1, lines[index]
            index += 1
            continue
        depth = 0
        opened = False
        index += 1
        while index < len(lines):
            code = OPAQUE.sub("", lines[index])
            index += 1
            depth += code.count("{") - code.count("}")
            opened = opened or "{" in code
            if (opened and depth <= 0) or (not opened and code.rstrip().endswith(";")):
                break


def violations(root: Path):
    found = []
    for path in sorted(root.glob("crates/*/src/**/*.rs")):
        relative = path.relative_to(root).as_posix()
        if path.name in {"tests.rs"} or path.name.endswith("_tests.rs") or "/tests/" in relative:
            continue
        found.extend(f"{relative}:{hit}" for hit in branches(path.read_text(encoding="utf-8")))
    return found


def branches(text: str):
    """`line: text` of every forbidden form in the production lines of `text`,
    including forms split across lines."""
    kept = list(production_lines(text))
    joined = "\n".join(line for _, line in kept)
    starts = [0]
    for _, line in kept:
        starts.append(starts[-1] + len(line) + 1)
    for match in BRANCH.finditer(joined):
        index = next(i for i in range(len(kept)) if starts[i + 1] > match.start())
        yield f"{kept[index][0]}: {kept[index][1].strip()}"


class ErrorFieldControlFlowTests(unittest.TestCase):
    def test_no_production_code_branches_on_the_error_label(self):
        self.assertEqual(violations(ROOT), [])

    def test_the_pattern_finds_the_forms_it_forbids(self):
        for line in [
            'if error.field == "x" {',
            "match e.field {",
            'err.field.starts_with("bgp_")',
            'refused.field != "y"',
            'matches!(\n    error.field,\n    "flows" | "segments"\n)',
            'matches!(&e.field, "x")',
        ]:
            self.assertTrue(BRANCH.search(line), line)
        for line in [
            'Error::new(ErrorCode::Usage, 0, "field", "x")',
            "error.code == ErrorCode::LimitExceeded",
            "self.field == other",
        ]:
            self.assertFalse(BRANCH.search(line), line)

    def test_only_the_test_item_is_skipped(self):
        text = "\n".join(
            [
                "fn a() {}",
                "#[cfg(test)]",
                "fn helper() {",
                '    let s = "}";',
                '    if error.field == "x" {}',
                "}",
                "#[cfg(test)]",
                "mod tests;",
                "fn b() {",
                '    if error.field == "y" {}',
                "}",
                "    #[cfg(test)]",
                "    mod inner {",
                "        fn c() { match e.field {} }",
                "    }",
                "fn d() {}",
            ]
        )
        kept = [number for number, _ in production_lines(text)]
        self.assertEqual(kept, [1, 9, 10, 11, 16])


if __name__ == "__main__":
    unittest.main()
