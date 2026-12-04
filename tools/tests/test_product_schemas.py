"""JSON Schema checks on outputs that no golden case produces.

The Rust tests in `crates/product/tests/it/bgp_persisted_evidence.rs` pin their
outputs under `crates/product/tests/fixtures/schema_samples/` and assert that each
run reproduces them byte for byte, so validating the pinned samples here
validates exactly those outputs. The research interpretation document is built
by the container adapter from a product fixture capture. `scripts/check_schemas.py`
names these files as covered here.
"""

import json
import tempfile
import unittest
from pathlib import Path

from scripts.product_fixtures import packet, pcap
from tools.research import adapters
from tools.schemas import validate
from tools.tests import ROOT

SCHEMAS = ROOT / "docs/schemas"
SAMPLES = ROOT / "crates/product/tests/fixtures/schema_samples"
OCCURRENCE_SCHEMA = json.loads((SCHEMAS / "bgp.route-occurrence-reference.schema.json").read_text())
CAPTURED_EVENT_SCHEMA = json.loads(
    (SCHEMAS / "bgp.captured-source-event.v2.schema.json").read_text()
)
INTERPRETATION_SCHEMA = json.loads((SCHEMAS / "interpretation.v1.schema.json").read_text())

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
                    validate(occurrence, OCCURRENCE_SCHEMA)


class CapturedSourceEventSchema(unittest.TestCase):
    def test_decoded_continuity_events_validate(self):
        # Pinned by decoded_continuity_is_bound_to_source_and_cached_replay_is_inert.
        events = json.loads(
            (SAMPLES / "captured_source_event/decoded-gap-continuity.json").read_text()
        )
        self.assertEqual(len(events), 2)
        for event in events:
            validate(event, CAPTURED_EVENT_SCHEMA)


class InterpretationSchema(unittest.TestCase):
    def test_container_adapter_document_validates(self):
        with tempfile.TemporaryDirectory() as name:
            source = Path(name) / "source.pcap"
            source.write_bytes(pcap([packet(b"abc", "udp")]))
            document = adapters.container_normalize(source)
        self.assertTrue(document["observations"])
        validate(document, INTERPRETATION_SCHEMA)


if __name__ == "__main__":
    unittest.main()
