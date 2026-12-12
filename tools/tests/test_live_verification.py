"""Check committed files from the offline test provider. No capture privileges required."""

import hashlib
import json
import os
import struct
import subprocess
import sys
import unittest

from scripts.make_fixtures import block, idb, opt, shb
from tools.evidence.common import InvalidEvidence, canonical
from tools.evidence.index import DOMAIN
from tools.product.live import verify
from tools.tests import ROOT, test_live


@unittest.skipUnless(os.name == "posix", "private executable provider fixture")
class LiveVerification(unittest.TestCase):
    def setUp(self):
        self.provider = test_live.LiveCapture()
        self.addCleanup(self.provider.doCleanups)
        self.provider.setUp()
        self.directory = self.provider.root / "recording"
        self.marker = self.directory / "receipt.json"
        self.source = self.directory / "capture.pcapng"
        self.events = self.directory / "events.ndjson"

    def record(self, raw=None):
        if raw is not None:
            self.provider.source.write_bytes(raw)
        flags = [*self.provider.flags, "--profile", "it-light", "--run-id", "offline-trial"]
        return self.provider.live(self.directory.name, flags=flags)

    def cli(self, *flags):
        return subprocess.run(
            [sys.executable, "-B", "-m", "tools.product.live", "verify", self.directory, *flags],
            cwd=ROOT,
            capture_output=True,
            timeout=5,
        )

    def test_repeated_verification_and_independent_limits(self):
        receipt = self.record()
        before = {f: f.read_bytes() for f in self.directory.iterdir()}
        caps = dict(
            max_source_bytes=int(receipt["source_bytes"]),
            max_output_bytes=int(receipt["events_bytes"]),
            max_packets=int(receipt["packets"]),
        )
        self.assertEqual(verify(self.directory), receipt)
        self.assertEqual(verify(self.directory, **caps), receipt)
        for key, value in caps.items():
            with self.subTest(key=key), self.assertRaises(InvalidEvidence):
                verify(self.directory, **{key: value - 1})
        self.assertEqual(before, {f: f.read_bytes() for f in self.directory.iterdir()})
        result = self.cli("--max-packets", "2")
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = json.loads(result.stdout)
        self.assertTrue(summary["local_bytes_verified"])
        self.assertEqual(summary["source_sha256"], receipt["source_sha256"])
        self.assertEqual(summary["last_event_sha256"], receipt["last_event_sha256"])

    def test_big_endian_last_statistics_and_unknown_counters(self):
        receipt = self.record(test_live.fixture(">", ((4, 2**44), (5, 5), (6, 3), (8, 2))))
        self.assertEqual(verify(self.directory), receipt)
        self.assertIsNone(receipt["statistics"]["isb_osdrop"])
        for key, value in receipt["statistics"].items():
            with self.subTest(key=key), self.assertRaisesRegex(InvalidEvidence, key):
                changed = value + 1 if type(value) is int else str(int(value or 0) + 1)
                stats = receipt["statistics"] | {key: changed}
                self.marker.write_bytes(canonical(receipt | {"statistics": stats}) + b"\n")
                verify(self.directory)

    def test_exact_option_limit_and_clocked_statistics(self):
        endian = ">"
        head = shb(endian) + idb(1, 256, res=0x8A, offset=-7, e=endian)
        body = struct.pack(">III", 0, 3, 257) + opt(1, b"x", endian) * 4096
        stats = block(5, body + opt(0, b"", endian) + b"tail", endian)
        self.provider.source.write_bytes(head + stats)
        receipt = self.provider.live(
            self.directory.name,
            caps=[
                "--max-packets",
                "3",
                "--max-source-bytes",
                "65536",
                "--max-output-bytes",
                "131072",
            ],
        )
        self.assertEqual(verify(self.directory), receipt)

    def test_quiet_capture_and_truncated_simple_packet(self):
        raw = shb() + idb(1, 16)
        quiet = self.record(raw)
        self.assertEqual(verify(self.directory), quiet)
        self.assertIsNone(quiet["statistics"]["statistics_record_offset"])
        self.provider.source.write_bytes(raw + block(3, struct.pack("<I", 48) + bytes(16)))
        truncated = self.provider.live("truncated")
        self.assertEqual(verify(self.provider.root / "truncated"), truncated)
        self.assertEqual(truncated["statistics"]["truncated_packets"], "1")

    def test_receipt_is_required_and_members_must_be_regular_files(self):
        self.record()
        partial = self.directory / "receipt.json.partial"
        self.marker.rename(partial)
        result = self.cli()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"receipt.json", result.stderr)
        self.assertNotIn(b"Traceback", result.stderr)
        self.marker.symlink_to(partial)
        with self.assertRaises(InvalidEvidence):
            verify(self.directory)
        self.marker.unlink()
        partial.rename(self.marker)
        self.events.unlink()
        os.mkfifo(self.events)
        with self.assertRaises(InvalidEvidence):
            verify(self.directory)

    def test_malformed_or_inconsistent_receipt(self):
        receipt = self.record()
        for key, value in (
            ("schema", "other.v1"),
            ("lossless_capture_established", 0),
            ("events", "1"),
            ("events_bytes", "1"),
            ("source_bytes", "1"),
            ("packets", "1"),
            ("packet_limit", "1"),
            ("event_byte_limit", "1"),
            ("source_byte_limit", "4097"),
            ("duration_limit_seconds", "0"),
            ("requested_snaplen", 0),
            ("requested_buffer_mib", 129),
            ("profile", "ics-full"),
            ("run_id", "unrelated-run"),
            ("source_sha256", "0" * 64),
            ("last_event_sha256", "0" * 64),
        ):
            with self.subTest(key=key), self.assertRaises(InvalidEvidence):
                self.marker.write_bytes(canonical(receipt | {key: value}) + b"\n")
                verify(self.directory)
        raw = canonical(receipt)
        for malformed in (b"{", b"\xff", b'{"packets":"2",' + raw[1:], raw + b" " * 32768):
            with self.assertRaises(InvalidEvidence):
                self.marker.write_bytes(malformed)
                verify(self.directory)

    def test_changed_bytes_and_malformed_statistics(self):
        receipt = self.record()
        original = self.source.read_bytes()
        for altered in (
            original.replace(b"offline", b"on-line", 1),
            test_live.fixture(counters=((4, 6), (4, 3))),
            original[:-1],
        ):
            with self.assertRaises(InvalidEvidence):
                self.source.write_bytes(altered)
                verify(self.directory)
        self.source.write_bytes(original)
        rows = self.events.read_bytes()
        for altered in (
            rows.replace(b'"observed"', b'"rejected"', 1),
            rows[:-1],
            rows + b"\n",
            b"[" * 2000 + b"\n",
            b'{"event":{"schema":[]},"event_sha256":"","previous_sha256":""}\n',
        ):
            with self.assertRaises(InvalidEvidence):
                self.events.write_bytes(altered)
                self.marker.write_bytes(canonical(receipt | {"events_bytes": str(len(altered))}))
                verify(self.directory)

    def test_rehashed_events_must_still_agree_with_the_recording(self):
        receipt = self.record()
        lines = self.events.read_bytes().splitlines()
        for kind, name, value in (
            ("capture.start", "product_implementation", "other/2.0"),
            ("packet.observed", "data_offset", "0"),
            ("packet.observed", "packet_sha256", "0" * 64),
            ("capture.metadata", "record_sha256", "0" * 64),
            ("capture.metadata", "declared_length", "40"),
            ("capture.metadata", "clock", {"resolution_code": 9, "offset_seconds": "0"}),
            ("capture.metadata", "timestamp", {"unix_ns": "5", "raw": None}),
            ("packet.observed", "packets", []),
            ("capture.start", "reconstruction_scope", "unknown"),
            ("capture.complete", "records", "0"),
            ("capture.complete", "source_sha256", "0" * 64),
            ("capture.complete", "complete_container_read", 1),
        ):
            with self.subTest(name=name):
                previous = bytes(32)
                with self.events.open("wb") as stream:
                    for line in lines:
                        row = json.loads(line)
                        if row["event"]["kind"] == kind:
                            if name in ("clock", "declared_length", "timestamp"):
                                target = row["event"]["data"]["detail"]
                                if name in target:
                                    target[name] = value
                            elif name == "packets":
                                row["event"]["evidence"][name] = value
                            else:
                                row["event"]["data"][name] = value
                        row["previous_sha256"] = previous.hex()
                        previous = hashlib.sha256(
                            DOMAIN + previous + canonical(row["event"])
                        ).digest()
                        row["event_sha256"] = previous.hex()
                        stream.write(canonical(row) + b"\n")
                updated = dict(
                    receipt,
                    events_bytes=str(self.events.stat().st_size),
                    last_event_sha256=previous.hex(),
                )
                self.marker.write_bytes(canonical(updated) + b"\n")
                with self.assertRaisesRegex(InvalidEvidence, name):
                    verify(self.directory)

    def test_cancellation_mid_stream_reaches_the_caller(self):
        self.record()
        calls = 0
        stop = ValueError("cancelled")

        def check_cancel():
            nonlocal calls
            calls += 1
            if calls == 6:
                raise stop

        with self.assertRaises(ValueError) as caught:
            verify(self.directory, check_cancel=check_cancel)
        self.assertIs(caught.exception, stop)
