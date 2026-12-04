"""The BGP support matrix in docs/product/BGP_COMPLETION.md: one bounded row per
declared profile area, each pointing at repository code and tests. The docs gate
checks that the linked files exist; this test checks the table's shape."""

import re
import unittest

from tools.tests import ROOT

DOCUMENT = ROOT / "docs" / "product" / "BGP_COMPLETION.md"
COLUMNS = ["ID", "Area", "Feature", "State", "Code", "Tests", "Remaining"]
AREAS = {
    "core",
    "capabilities",
    "nlri",
    "core_attributes",
    "common_extensions",
    "as_semantics",
    "refresh_restart",
    "route_state",
    "policy",
    "external_input",
    "product_integration",
    "stream_evidence",
    "qualification",
}
# `qualified` would need normative, fuzz, corpus and scale evidence the profile
# does not have; no row may claim it.
STATES = {"open", "partial"}
LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")


def matrix_rows() -> list[dict[str, str]]:
    text = DOCUMENT.read_text(encoding="utf-8")
    section = text.split("\n## Support matrix\n", 1)[1].split("\n## ", 1)[0]
    lines = [line for line in section.splitlines() if line.startswith("|")]
    header = [cell.strip() for cell in lines[0].strip("|").split("|")]
    if header != COLUMNS:
        raise AssertionError(f"support matrix columns changed: {header}")
    rows = []
    for line in lines[2:]:
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) != len(COLUMNS):
            raise AssertionError(f"support matrix row has {len(cells)} cells: {line[:60]}")
        rows.append(dict(zip(COLUMNS, cells, strict=True)))
    return rows


class BgpSupportMatrixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = matrix_rows()

    def test_every_declared_profile_area_has_exactly_one_row(self):
        areas = [row["Area"] for row in self.rows]
        self.assertEqual(sorted(areas), sorted(AREAS))

    def test_rows_are_unique_bounded_and_point_to_repository_evidence(self):
        ids = set()
        for row in self.rows:
            with self.subTest(row=row["ID"]):
                self.assertRegex(row["ID"], r"^BGP-S\d{3}$")
                self.assertNotIn(row["ID"], ids)
                ids.add(row["ID"])
                self.assertIn(row["State"], STATES)
                self.assertTrue(row["Feature"])
                self.assertTrue(row["Remaining"])
                for column in ("Code", "Tests"):
                    targets = LINK.findall(row[column])
                    if row["State"] == "open":
                        continue
                    self.assertTrue(targets, f"{row['ID']} has no {column} link")
                    for target in targets:
                        path = (DOCUMENT.parent / target.split("#", 1)[0]).resolve()
                        self.assertTrue(path.is_relative_to(ROOT), target)
                        self.assertTrue(path.is_file(), f"{row['ID']} {column}: {target}")


if __name__ == "__main__":
    unittest.main()
