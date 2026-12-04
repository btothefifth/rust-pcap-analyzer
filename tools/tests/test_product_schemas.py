"""JSON Schema checks on outputs that no golden case produces.

The Rust tests in `crates/product/tests/it/bgp_persisted_evidence.rs` pin their
outputs under `crates/product/tests/fixtures/schema_samples/` and assert that each
run reproduces them byte for byte, so validating the pinned samples here
validates exactly those outputs. The research interpretation document is built
by the container adapter from a product fixture capture; the container-inspection
chain by the desktop worker's container-only mode from a pcapng with metadata
blocks. `scripts/check_schemas.py` names these files as covered here.
"""

import io
import json
import struct
import tempfile
import unittest
from pathlib import Path

from scripts.product_fixtures import packet, pcap
from tools.desktop import worker
from tools.evidence.common import InvalidEvidence, canonical
from tools.evidence.index import ChainReader
from tools.research import adapters
from tools.schemas import ValidationError, Validator, validate
from tools.tests import ROOT

SCHEMAS = ROOT / "docs/schemas"
SAMPLES = ROOT / "crates/product/tests/fixtures/schema_samples"
OCCURRENCE_SCHEMA = json.loads((SCHEMAS / "bgp.route-occurrence-reference.schema.json").read_text())
CAPTURED_EVENT_SCHEMA = json.loads(
    (SCHEMAS / "bgp.captured-source-event.v6.schema.json").read_text()
)
PIPELINE_BOUNDARY_SCHEMA = json.loads(
    (SCHEMAS / "bgp.pipeline-boundary.v2.schema.json").read_text()
)
INTERPRETATION_SCHEMA = json.loads((SCHEMAS / "interpretation.v1.schema.json").read_text())
INSPECTION_SCHEMA = json.loads((SCHEMAS / "container-inspection.v1.schema.json").read_text())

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
        spanned = next(event for event in events if event["spans"])
        old = dict(spanned, spans=[dict(spanned["spans"][0], packet={"capture": "0" * 64})])
        with self.assertRaises(ValidationError):
            validate(old, CAPTURED_EVENT_SCHEMA)


class PipelineBoundarySchema(unittest.TestCase):
    def test_pinned_boundary_receipt_validates(self):
        # Pinned by bgp_capture_bad_common_header_preserves_scoped_gap_without_resynchronization.
        receipt = json.loads((SAMPLES / "pipeline_boundary/header-gap.json").read_text())
        validate(receipt, PIPELINE_BOUNDARY_SCHEMA)
        bad = dict(receipt, endpoint_state_claimed=True)
        with self.assertRaises(ValidationError):
            validate(bad, PIPELINE_BOUNDARY_SCHEMA)


class InterpretationSchema(unittest.TestCase):
    def test_container_adapter_document_validates(self):
        with tempfile.TemporaryDirectory() as name:
            source = Path(name) / "source.pcap"
            source.write_bytes(pcap([packet(b"abc", "udp")]))
            document = adapters.container_normalize(source)
        self.assertTrue(document["observations"])
        validate(document, INTERPRETATION_SCHEMA)


class ContainerInspectionSchema(unittest.TestCase):
    def test_container_only_worker_lines_validate_and_index(self):
        with tempfile.TemporaryDirectory() as name:
            source = Path(name) / "source.pcapng"
            source.write_bytes(pcapng_with_metadata())
            raw = list(worker.inspection_lines(source, "inspection"))
            lines = [json.loads(line) for line in raw]
            kinds = [line["event"]["kind"] for line in lines]
            # Section header, interface and name-resolution blocks are opaque metadata.
            self.assertEqual(
                kinds,
                ["capture.start", *["capture.metadata"] * 3, "packet.observed", "capture.complete"],
            )
            validator = Validator(INSPECTION_SCHEMA)
            for line in lines:
                errors = list(validator.iter_errors(line, INSPECTION_SCHEMA["$defs"]["line"], "$"))
                self.assertEqual(errors, [], line["event"]["kind"])
            # The index reads the chain under its own domain, not event.v2's.
            events = list(ChainReader(io.BytesIO(b"".join(raw))))
            self.assertEqual(len(events), 6)
            forged = json.loads(raw[0])
            forged["event"]["schema"] = "pcap-evidence.event.v2"
            with self.assertRaises(InvalidEvidence):
                list(ChainReader(io.BytesIO(canonical(forged) + b"\n" + b"".join(raw[1:]))))


def pcapng_with_metadata():
    """A section header, an interface, a name-resolution block and one packet."""

    def block(kind, body):
        body += b"\0" * (-len(body) % 4)
        length = 12 + len(body)
        return struct.pack("<II", kind, length) + body + struct.pack("<I", length)

    shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = block(1, struct.pack("<HHI", 1, 0, 65535))
    nrb = block(4, struct.pack("<HH", 0, 0))
    data = bytes(14)
    epb = block(6, struct.pack("<IIIII", 0, 0, 1, len(data), len(data)) + data)
    return shb + idb + nrb + epb


if __name__ == "__main__":
    unittest.main()
