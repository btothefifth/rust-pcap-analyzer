"""Exercise the private offline build across block and commit boundaries."""

import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.desktop import compact, event_build, store, worker
from tools.evidence.common import InvalidEvidence, canonical, digest_hex
from tools.tests import ROOT


class OfflineBuild(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source = ROOT / "fixtures/semantics/modbus_fc23_split.pcap"
        self.log = self.root / "events.ndjson"
        self.lines = list(worker.inspection_lines(self.source, "offline"))
        self.log.write_bytes(b"".join(self.lines))
        self.out = self.root / "events.sqlite"
        self.enterContext(patch.object(worker, "BATCH_BYTES", 1))

    def test_block_order_and_projection_across_commits(self):
        seals = []
        for batch in (1, 3, 8192):
            out = self.root / f"{batch}.sqlite"
            result = event_build.build(self.log, out, self.source, batch=batch, disk_bytes=8 << 20)
            with store.read_db(out) as db:
                exported = io.BytesIO()
                seals.append(compact.verify(db, output=exported))
                self.assertEqual(seals[-1], result["seal"])
                self.assertEqual(exported.getvalue(), self.log.read_bytes())
                self.assertEqual(
                    db.execute("SELECT count(*) FROM blocks WHERE records=1").fetchone()[0],
                    len(self.lines),
                )
        self.assertEqual(seals, [seals[0]] * 3)

    def test_compression_failure_after_commit_discards_stage(self):
        encode = compact._encode_block

        def fail(first, records, raw, block):
            if block == 3:
                raise OSError("compression failed")
            return encode(first, records, raw, block)

        with (
            patch.object(compact, "_encode_block", fail),
            self.assertRaisesRegex(OSError, "compression failed"),
        ):
            event_build.build(self.log, self.out, self.source, batch=2, disk_bytes=8 << 20)
        self.assertEqual(list(self.root.iterdir()), [self.log])

    def test_invalid_tail_after_queued_blocks_never_publishes(self):
        for bad in (b'"d\\u0061ta":null,"data":', b'"x":0.5,"data":', b'"data": '):
            tail = self.lines[-1].replace(b'"data":', bad, 1)
            self.log.write_bytes(b"".join(self.lines[:-1]) + tail)
            with self.assertRaises(InvalidEvidence):
                event_build.build(self.log, self.out, self.source, disk_bytes=8 << 20)
            self.assertEqual(list(self.root.iterdir()), [self.log])


class CanonicalEvidence(unittest.TestCase):
    def test_only_exact_lowercase_sha256(self):
        value = "a0" * 32
        self.assertEqual(digest_hex(value), bytes.fromhex(value))
        for bad in (value.upper(), value[:-1], "  " + value[2:], value + "\n", "０" * 64, None):
            with self.subTest(value=bad), self.assertRaises(InvalidEvidence):
                digest_hex(bad)

    def test_canonical_text_and_invalid_numbers(self):
        value = {"b": ["🛠", '"', "\n", None], "a": False}
        expected = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        self.assertEqual(canonical(value), expected.encode())
        with self.assertRaises(ValueError):
            canonical([float("nan")])
