"""Pin one complete quiet preview and exercise both provisional line shapes."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.make_fixtures import idb, shb
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.native import binary

SAMPLE = ROOT / "tools/tests/fixtures/schema_samples/live-preview.v1.ndjson"
SCHEMAS = ROOT / "docs/schemas"


def quiet_preview():
    with tempfile.TemporaryDirectory() as directory:
        source = Path(directory) / "capture.pcapng.partial"
        source.write_bytes(shb() + idb(1, 65535))
        return subprocess.check_output(
            [
                binary("pcap-product"),
                "preview",
                directory,
                "--max-source-bytes",
                "4096",
                "--max-output-bytes",
                "131072",
                "--max-packets",
                "3",
            ],
            timeout=3,
        )


class PreviewSchema(unittest.TestCase):
    def test_quiet_prefix_matches_pinned_lines(self):
        self.assertEqual(quiet_preview(), SAMPLE.read_bytes())

    def test_preview_lines(self):
        preview = Validator(json.loads((SCHEMAS / "live-preview.v1.schema.json").read_bytes()))
        event = Validator(json.loads((SCHEMAS / "event.v2.schema.json").read_bytes()))
        *rows, end = [json.loads(line) for line in SAMPLE.read_bytes().splitlines()]
        self.assertEqual(end["kind"], "preview.end")
        self.assertEqual(end["data"]["events"], str(len(rows)))
        self.assertEqual(preview.errors(end), [])
        for row in rows:
            self.assertEqual(row["kind"], "preview.event")
            self.assertEqual(preview.errors(row), [])
            self.assertEqual(event.errors(row["data"]), [])

        first = rows[0]
        data = first["data"]
        for kind in event.root["properties"]["kind"]["enum"]:
            with self.subTest(kind=kind):
                errors = preview.errors(dict(first, data=dict(data, kind=kind)))
                self.assertEqual(bool(errors), kind in {"capture.aborted", "capture.complete"})

        summary = end["data"]
        counters = summary["statistics"]
        known = dict(counters, statistics_record_offset="72", isb_ifrecv=str(2**44), isb_ifdrop="0")
        self.assertEqual(preview.errors(dict(end, data=dict(summary, statistics=known))), [])
        missing = counters.copy()
        del missing["isb_ifdrop"]
        for bad in (
            dict(first, provisional=False),
            dict(end, provisional=1),
            dict(end, kind="preview.complete"),
            dict(first, previous_sha256="0" * 64),
            dict(first, data=summary),
            dict(end, data=data),
            dict(first, data=dict(data, schema="pcap-evidence.event.v1")),
            dict(first, data=dict(data, source_binding="complete")),
            dict(first, data=dict(data, sequence="0")),
            dict(end, data=dict(summary, events=3)),
            dict(end, data=dict(summary, source_bytes="072")),
            dict(end, data=dict(summary, source_sha256="A" * 64)),
            dict(end, data=dict(summary, lossless_capture_established=True)),
            dict(end, data=dict(summary, statistics=missing)),
            dict(end, data=dict(summary, statistics=dict(counters, isb_ifdrop=0))),
            dict(end, data=dict(summary, statistics=dict(counters, snaplen=-1))),
        ):
            with self.subTest(row=bad):
                self.assertTrue(preview.errors(bad))
