"""The docs gate's patterns and link resolution."""

import unittest

from scripts import check_docs
from tools.tests import ROOT


class CheckDocsTests(unittest.TestCase):
    def test_residue_patterns(self):
        self.assertTrue(check_docs.DATE.search("on 2026-10-03 the codes"))
        self.assertFalse(check_docs.DATE.search("version 12026-10-031"))
        for text in ("PR #5", "pr5", "/pull/12", "pull request #3"):
            self.assertTrue(check_docs.PULL.search(text), text)
        self.assertFalse(check_docs.PULL.search("prefix 5 and approach"))
        self.assertEqual(check_docs.HEX.findall("commit `8aa92ad` and c500"), ["8aa92ad"])
        # Part of a longer token is not a candidate.
        self.assertEqual(check_docs.HEX.findall("0x8aa92ad1x and abcdef1234_x"), [])

    def test_only_git_commits_count_as_commits(self):
        head = check_docs.subprocess.run(
            ["git", "rev-parse", "--short=10", "HEAD"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        self.assertEqual(check_docs.commits({head, "e5810000"}), {head})

    def test_link_targets(self):
        target = check_docs.link_target("docs/STATUS.md", "../CONTRIBUTING.md#local-checks")
        self.assertEqual(target, (ROOT / "CONTRIBUTING.md").resolve())
        self.assertEqual(
            check_docs.link_target("README.md", "crates/core/src/lib.rs:12"),
            (ROOT / "crates/core/src/lib.rs").resolve(),
        )
        for skipped in ("https://example.org/x", "#section", "mailto:a@b"):
            self.assertIsNone(check_docs.link_target("README.md", skipped))

    def test_the_repository_passes(self):
        self.assertEqual(check_docs.check(check_docs.tracked_markdown()), [])


if __name__ == "__main__":
    unittest.main()
