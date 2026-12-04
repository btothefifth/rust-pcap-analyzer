"""JSON Schema checks on outputs that the product Rust tests produce.

The Rust tests in `crates/product/tests/it/bgp_persisted_evidence.rs` pin their
outputs under `crates/product/tests/fixtures/schema_samples/` and assert that each
run reproduces them byte for byte, so validating the pinned samples here
validates exactly those outputs.
"""

import json
import unittest

import jsonschema

from tools.tests import ROOT

SAMPLES = ROOT / "crates/product/tests/fixtures/schema_samples"
OCCURRENCE_SCHEMA = json.loads(
    (ROOT / "docs/product/bgp-route-occurrence-reference.schema.json").read_text()
)

# Every sample `schema_sample` pins: the imported-collector query, and the query
# and policy outputs of each repeated-source-occurrence variant.
OCCURRENCE_SAMPLES = (
    "imported-collector-query",
    *(
        f"repeated-{variant}-{output}"
        for variant in ("immutable", "native-replay", "repeat")
        for output in ("policy", "query")
    ),
)


def occurrence_refs(document):
    rows = document.get("routes", document.get("alternatives", []))
    return [
        occurrence
        for row in rows
        for version in row["version_occurrences"]
        for occurrence in version["occurrences"]
    ]


class OccurrenceReferenceSchema(unittest.TestCase):
    def test_samples_are_exactly_the_pinned_set(self):
        found = sorted(path.stem for path in SAMPLES.glob("*.json"))
        self.assertEqual(found, sorted(OCCURRENCE_SAMPLES))

    def test_every_occurrence_reference_validates(self):
        for name in OCCURRENCE_SAMPLES:
            with self.subTest(sample=name):
                document = json.loads((SAMPLES / f"{name}.json").read_text())
                refs = occurrence_refs(document)
                self.assertTrue(refs)
                for occurrence in refs:
                    jsonschema.validate(occurrence, OCCURRENCE_SCHEMA)


if __name__ == "__main__":
    unittest.main()
