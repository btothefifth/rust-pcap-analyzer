"""The docs gate's patterns and link resolution."""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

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
        # A same-directory `name.rs:42` is a file, not a URL scheme.
        self.assertEqual(
            check_docs.link_target("crates/core/src/x.md", "lib.rs:42"),
            (ROOT / "crates/core/src/lib.rs").resolve(),
        )

    def failures_in(self, text):
        """Check a page beside another one, not in the repository, where other tests look around."""
        with (
            tempfile.TemporaryDirectory() as root,
            mock.patch.object(check_docs, "ROOT", Path(root).resolve()),
        ):
            (Path(root) / "docs").mkdir()
            (Path(root) / "docs" / "page.md").write_text(text, encoding="utf-8")
            (Path(root) / "other.md").write_text("# Support matrix\n", encoding="utf-8")
            return [f.split(": ", 1)[1] for f in check_docs.check(["docs/page.md"])]

    def test_links_in_prose_references_and_fences(self):
        missing = "link target missing: missing.md"
        self.assertEqual(self.failures_in("[a](missing.md)\n"), [missing])
        self.assertEqual(self.failures_in("[a]: missing.md\n"), [missing])
        self.assertEqual(self.failures_in("`[a](missing.md)`\n"), [])
        self.assertEqual(self.failures_in("```\n[a](missing.md)\n```\n"), [])
        # A shorter or different fence inside a longer one does not close it.
        self.assertEqual(self.failures_in("```\n~~~\n[a](missing.md)\n```\n"), [])
        nested = "````\n```\n[a](missing.md)\n```\n````\n[b](missing.md)\n"
        self.assertEqual(self.failures_in(nested), [missing])

    def test_fragments_must_name_a_heading(self):
        good = "[m](../other.md#support-matrix)\n"
        self.assertEqual(self.failures_in(good), [])
        bad = "[m](../other.md#no-such-heading)\n"
        self.assertEqual(
            self.failures_in(bad), ["link anchor missing: ../other.md#no-such-heading"]
        )
        page = (
            "# Top `code` [x](y.md) here\n\n## Again\n\n## Again\n\n"
            "[a](#again-1) [b](#top-code-x-here)\n"
        )
        self.assertEqual(self.failures_in(page.replace("y.md", "#again")), [])
        self.assertEqual(self.failures_in("## One\n\n[a](#two)\n"), ["link anchor missing: #two"])

    def test_history_files_are_exact(self):
        self.assertTrue(check_docs.history("AGENTS.md"))
        self.assertTrue(check_docs.history("docs/archive/2026/x.md"))
        self.assertFalse(check_docs.history("AGENTS.md.notes.md"))

    def test_all_digit_and_all_letter_tokens_are_asked_of_git(self):
        asked = []

        def every_token_a_commit(tokens):
            asked.extend(sorted(tokens))
            return set(tokens)

        with mock.patch.object(check_docs, "commits", every_token_a_commit):
            failures = self.failures_in("see 4899412, addbffb and ADDBFFC\n")
        self.assertEqual(asked, ["4899412", "ADDBFFC", "addbffb"])
        self.assertEqual(failures, ["commit 4899412", "commit addbffb", "commit ADDBFFC"])

    def test_the_repository_passes(self):
        self.assertEqual(check_docs.check(check_docs.tracked_markdown()), [])


if __name__ == "__main__":
    unittest.main()
