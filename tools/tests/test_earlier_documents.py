"""Documents of the last program from before schemas were widened in place (ADR 0002).

Its workspace over a synthetic capture wrote them. `documents.ndjson` has one of each kind, and
`case.zip` is a saved case with the packets and their replay.
"""

import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from scripts.check_schemas import BY_ID, SCHEMAS
from tools.desktop.investigation.common import read
from tools.desktop.workspace import Workspace
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.native import binary

EARLIER = ROOT / "tools/tests/fixtures/earlier"
# The schemas that were widened, as the CHANGELOG names them.
WIDENED = {
    f"pcap-evidence.{name}.v1"
    for name in (
        "analysis-diff",
        "anomaly-run",
        "case-manifest",
        "evidence-link",
        "investigation-answer",
        "process-timeline",
        "quality-view",
        "replay-job",
        "search-coverage",
        "session-export-manifest",
        "session-parts",
        "session-replay",
        "transaction-projection-manifest",
        "workspace-manifest",
    )
}


def documents():
    found = list(map(json.loads, (EARLIER / "documents.ndjson").read_text().splitlines()))
    with zipfile.ZipFile(EARLIER / "case.zip") as case:
        found += [json.loads(case.read(n)) for n in case.namelist() if n.endswith(".json")]
    return {d["schema"]: d for d in found if "schema" in d}


class Earlier(unittest.TestCase):
    def test_a_widened_schema_accepts_what_the_earlier_program_wrote(self):
        found = documents()
        self.assertLessEqual(WIDENED, found.keys())
        for name, document in found.items():
            with self.subTest(name=name):
                self.assertEqual(Validator(read(SCHEMAS / BY_ID[name])).errors(document), [])
        # These have what this version writes in another way.
        self.assertNotIn("connection_ends", found["pcap-evidence.session-replay.v1"])
        rows = found["pcap-evidence.transaction-projection-manifest.v1"]
        self.assertEqual(rows["schema_version"], 1)

    def test_a_case_of_the_earlier_program_can_be_read(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        workspace = Workspace(root / "workspace", EARLIER, binary().parent)
        self.addCleanup(workspace.close)
        case = workspace.call("case-import", dict(path="case.zip"))
        (finding,) = case["findings"]
        self.assertEqual(
            [finding[k] for k in ("records", "derived", "reproduction")],
            ["record_verified", "recomputed", "reproduction_unavailable"],
        )


if __name__ == "__main__":
    unittest.main()
