"""Shape and disposition checks against depth event documents produced by the Rust writers."""

import json
import tempfile
import unittest
from pathlib import Path

from tools.schemas import Validator
from tools.tests import ROOT, stations
from tools.tests.captures import Plant
from tools.tests.native import require_binary, run


def schema(name):
    return Validator(json.loads((ROOT / "docs/schemas" / f"{name}.schema.json").read_text()))


class ReconciliationSchemas(unittest.TestCase):
    def records(self, capture, field):
        """The records of this kind that `pcap-depth` writes for a capture."""
        program = require_binary(self)
        with tempfile.TemporaryDirectory() as folder:
            made = Path(folder, "made")
            run(program, "analyze", capture, "--workspace", made)
            lines = (made / "events.ndjson").read_text().splitlines()
        rows = (json.loads(line)["event"]["data"] for line in lines)
        return [row[field] for row in rows if field in row]

    def record(self, capture, field):
        return self.records(ROOT / "crates" / capture, field)[0]

    def answered(self, objects):
        """What is said about files where a DNP3 station answers with these objects."""
        plant = Plant().connect("a", service=stations.DNP3)
        plant.send("a", 1, stations.dnp3(129, objects))
        with tempfile.TemporaryDirectory() as folder:
            capture = Path(folder, "answer.pcap")
            capture.write_bytes(plant.pcap())
            return self.records(capture, "depth_file_transfer")

    def assert_closed_record(self, validator, record):
        self.assertEqual(validator.errors(record), [])
        self.assertTrue(validator.errors(dict(record, unknown=True)))
        for key in record:
            with self.subTest(removed=key):
                incomplete = record.copy()
                del incomplete[key]
                self.assertTrue(validator.errors(incomplete))

    def test_dnp3_diagnostic_and_transfer_have_distinct_required_members(self):
        validator = schema("dnp3-file-reconciliation.v1")
        # The header of a file object without its count. That of another object is as short.
        (diagnostic,) = self.answered(bytes((70, 4, 0x5B)))
        self.assertEqual(diagnostic["reason"], "file_object_header_truncated")
        self.assertEqual(self.answered(bytes((60, 2, 6))), [])
        transfer = self.record(
            "product/tests/fixtures/dnp3_file_status.pcap", "depth_file_transfer"
        )
        self.assertEqual(diagnostic["status"], transfer["status"])
        for record in (diagnostic, transfer):
            self.assert_closed_record(validator, record)
        for status, reason in (
            ("unsupported", "mixed_file_and_non_file_objects"),
            ("unsupported", "file_object_qualifier_unsupported"),
            ("ambiguous", "one_application_message_contains_multiple_file_handles"),
        ):
            self.assertEqual(validator.errors(dict(diagnostic, status=status, reason=reason)), [])
            self.assertTrue(validator.errors(dict(diagnostic, reason=reason)))
        self.assertTrue(validator.errors(dict(diagnostic, file_handle=7)))
        self.assertTrue(validator.errors(dict(transfer, reason=diagnostic["reason"])))

    def test_dnp3_coverage_and_conflict_require_supporting_fields(self):
        validator = schema("dnp3-file-reconciliation.v1")
        transfer = self.record(
            "product/tests/fixtures/dnp3_file_status.pcap", "depth_file_transfer"
        )
        transport_status = dict(
            transfer,
            variations=[6],
            declared_file_size=None,
            maximum_block_size=None,
            request_ids=[],
            missing_blocks=[],
        )
        self.assertEqual(validator.errors(transport_status), [])
        self.assertTrue(validator.errors(dict(transport_status, request_ids=[7])))
        self.assertTrue(validator.errors(dict(transport_status, variations=[4, 6])))
        for conflict in ({"metadata_conflict": True}, {"conflicting_blocks": [0]}):
            self.assertEqual(validator.errors(dict(transfer, status="ambiguous", **conflict)), [])
            self.assertTrue(validator.errors(dict(transfer, **conflict)))
        empty = dict(
            transfer,
            status="candidate_complete_source_coverage",
            declared_file_size=0,
            missing_blocks=[],
            status_without_content_blocks=[],
            variations=[4],
        )
        self.assertEqual(validator.errors(empty), [])
        self.assertTrue(validator.errors(dict(empty, missing_blocks=["0"])))
        self.assertTrue(
            validator.errors(dict(empty, declared_file_size=None, maximum_block_size=None))
        )
        for change in (
            {"status": "ambiguous"},
            {"status": "complete"},
            {"declared_file_size": None},
            {"maximum_block_size": None},
            {"witnesses": []},
            {"missing_blocks": ["-1"]},
            {"request_ids": [65536]},
            {"request_ids": [7, 7]},
            {"status_codes": [256]},
            {"variations": [3]},
            {"source_binding": "unknown"},
        ):
            with self.subTest(change=change):
                self.assertTrue(validator.errors(dict(transfer, **change)))

    def test_bgp_pipeline_variants_cannot_mix_receipts(self):
        validator = schema("bgp.pipeline-receipt.v2")
        applied = self.record("product/tests/fixtures/bgp.pcap", "depth_bgp_pipeline")
        common = {key: applied[key] for key in ("schema", "record_id", "endpoint_state_claimed")}
        unscoped = dict(common, status="unscoped", session=None)
        rejected = dict(
            common, status="rejected", code="limit_exceeded", field="budget", offset="0"
        )
        for record in (applied, unscoped, rejected):
            self.assert_closed_record(validator, record)
            self.assertTrue(validator.errors(dict(record, record_id=None)))
        self.assertTrue(validator.errors(dict(unscoped, **rejected)))
        self.assertTrue(validator.errors(dict(applied, **unscoped)))
        self.assertTrue(validator.errors(dict(applied, **rejected)))
        self.assertTrue(validator.errors(dict(applied, session_status="missing_scope")))
        self.assertTrue(validator.errors(dict(applied, rib_status="closed")))
        self.assertTrue(validator.errors(dict(rejected, offset="-1")))
