"""The codec benchmark must reject damaged directories and preserve original bytes."""

import io
import tempfile
import unittest
from pathlib import Path

from scripts import bench_event_codecs as bench
from tools.evidence.common import InvalidEvidence, digest_file
from tools.tests.test_evidence import chain, event_fixture, pcap


class EventCodecComparison(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.log = self.root / "events.ndjson"
        self.log.write_bytes(chain(event_fixture(pcap())))
        self.lines, self.metadata, self.facts = bench.load(self.log)
        self.picks = [0, 3, 4, len(self.lines) - 1]

    def test_bounded_offset_and_block_roundtrip(self):
        offsets = bench.offsets(self.log, self.lines, self.metadata, self.picks)
        self.assertEqual(offsets["bytes"], self.log.stat().st_size + 12 * len(self.lines))
        report = bench.blocks(
            self.root,
            self.lines,
            self.lines,
            self.picks,
            "zlib",
            1,
            1560,
            lambda x: x,
            digest_file(self.log),
            "json",
        )
        self.assertGreater(report["blocks"], 1)
        self.assertEqual(
            report["bytes"],
            sum((self.root / f).stat().st_size for f in ("blocks.bin", "blocks.dir")),
        )
        self.assertEqual(len(report["random"]["samples_ns"]), len(self.picks))
        self.assertEqual(
            [len(part) for _, part in bench.groups(self.lines, 1)], [1] * len(self.lines)
        )
        with self.assertRaises(InvalidEvidence):
            list(bench.groups([b"x" * (bench.LINE + 1)], 64 << 10))

    def test_bad_lengths_order_truncation_and_checksums(self):
        source = io.BytesIO()
        compress, decode = bench.codecs("zlib", 1)
        entries = bench.write_blocks(source, self.lines, 2000, compress)
        raw = source.getvalue()
        damaged = list(entries[0])
        lengths = list(damaged[-1])
        self.assertGreater(len(lengths), 1)
        lengths[0] -= 1
        lengths[1] += 1
        damaged[-1] = lengths
        for data, directory in (
            (raw[:-1], entries),
            (raw + b"x", entries),
            (b"\x00" + raw[1:], entries),
            (raw, list(reversed(entries))),
            (raw, [damaged, *entries[1:]]),
        ):
            with self.assertRaises(InvalidEvidence):
                bench.verify(io.BytesIO(data), directory, decode, lambda x: x, self.lines)

    def test_reopened_sqlite_layouts_are_equivalent(self):
        result = {"unavailable": ["duckdb"], "sqlite_layouts": []}
        bench.run_layouts(
            result, self.log, self.root, self.lines, self.metadata, self.facts, self.picks
        )
        layouts = result["sqlite_layouts"]
        self.assertGreaterEqual(len(layouts), 9)
        for layout in layouts:
            self.assertEqual(layout["bytes"], layout["page_count"] * layout["page_size"])
            self.assertEqual(layout["plans"]["protocol"]["rows"], 2)
            self.assertEqual(len(layout["random"]["samples_ns"]), len(self.picks))
        self.assertEqual(
            {row["omitted_index"] for row in layouts}, {None, "session", "kind", "protocol"}
        )
        self.assertEqual(self.log.read_bytes(), chain(event_fixture(pcap())))

    def test_input_must_be_sealed(self):
        self.log.write_bytes(b"".join(self.lines[:-1]))
        with self.assertRaisesRegex(InvalidEvidence, "missing capture.complete"):
            bench.load(self.log)
