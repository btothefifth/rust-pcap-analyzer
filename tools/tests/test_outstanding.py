import copy
import json
import unittest

from scripts import outstanding


class OutstandingTests(unittest.TestCase):
    def setUp(self):
        self.record = json.loads(outstanding.RECORD.read_text(encoding="utf-8"))
        self.page = outstanding.PAGE.read_text(encoding="utf-8")

    def test_the_repository_passes(self):
        self.assertEqual(outstanding.failures(self.record, self.page), [])

    def test_an_entry_does_not_leave_the_page_before_it_is_solved(self):
        entry = next(e for e in self.record["entries"] if not outstanding.solved(e))
        gone = "\n".join(
            row for row in self.page.splitlines() if not row.startswith(f"| {entry['id']} |")
        )
        self.assertEqual(
            outstanding.failures(self.record, gone), [f"{entry['id']} is open and not on the page"]
        )
        proof = dict(pull_request=1, commit="0" * 40, check="gate", fixture="test")
        entry |= dict(implemented=True, tested=True, evidence=[proof])
        self.assertEqual(outstanding.failures(self.record, gone), [])
        entry["left"] = "one case"
        self.assertEqual(len(outstanding.failures(self.record, gone)), 1)

    def test_what_is_done_names_its_evidence(self):
        for change, said in (
            (dict(implemented=True), "has no evidence"),
            (dict(measured=True, evidence=[{}]), "was tested before it was built"),
            (dict(implemented=True, evidence=[{}]), "evidence without a change and a check"),
            (dict(step="later"), "unknown step"),
            (dict(tested="yes"), "not true or false"),
        ):
            record = copy.deepcopy(self.record)
            entry = next(e for e in record["entries"] if not e["evidence"])
            entry |= change
            with self.subTest(change):
                found = [row for row in outstanding.failures(record, self.page) if said in row]
                self.assertEqual(len(found), 1, found)

    def test_a_number_is_used_once(self):
        self.record["entries"].append(self.record["entries"][0])
        self.assertIn("A1 is there twice", outstanding.failures(self.record, self.page))

    def test_table(self):
        rows = list(outstanding.table(self.record, "observers"))
        self.assertEqual([row[:4] for row in rows[2:]], ["| B1", "| B8", "| D1"])
        self.assertEqual({row.count("|") for row in rows}, {10})
