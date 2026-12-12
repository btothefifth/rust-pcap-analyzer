"""Read the synthetic capture with an independent container reader."""

import hashlib
import io
import json
import struct
import unittest
from pathlib import Path

from scripts import make_semantic_fixtures as maker
from scripts.timeline_fixture import NAME
from tools.evidence.containers import Reader

DIRECTORY = Path(__file__).resolve().parents[2] / "fixtures/semantics"


class TimelineFixtureTests(unittest.TestCase):
    def test_pinned_answers_and_clocks(self):
        generated, manifest = maker.generated()
        for suffix, sha in (
            (".pcap", "ca6a9b312a8c610ed596074d8b5dc566bd4553c38ce99a229f2d65f1371ebb7d"),
            (".untimed.pcapng", "2b5934666f29f73144ac977120cb12cb0116a5bb76c22e8a72fdbd49fdbef539"),
            (".map.json", "75c0994113a493d6acd67c99a9828871d9cfa2efcb0361ab310020885fbfb0c3"),
            (".expected.json", "00ac6d93221a8843503a19827c61e33ed6e3c97354ad550811b695bb58fe7737"),
        ):
            path = NAME + suffix
            self.assertEqual(hashlib.sha256(generated[path]).hexdigest(), sha)
            self.assertEqual(generated[path], (DIRECTORY / path).read_bytes())
        answers = json.loads(generated[NAME + ".expected.json"])
        raw = generated[answers["capture"]]
        # The specified .pcap filename contains PCAPNG. A classic capture
        # cannot preserve the tenth-of-a-nanosecond interface clock.
        self.assertEqual(raw[:4], bytes.fromhex("0a0d0d0a"))
        self.assertIn(
            dict(path=NAME + ".pcap", sha256=answers["sha256"], bytes=len(raw)),
            manifest["captures"],
        )
        packets = list(Reader(io.BytesIO(raw)).packets())
        for packet, expected in zip(packets, answers["packets"], strict=True):
            self.assertEqual(packet.row()["timestamp_ns"], expected["unix_ns"])
            self.assertEqual(packet.row()["packet_sha256"], expected["sha256"])
        for label, item in answers["exchanges"].items():
            for side in ("request", "response"):
                if n := item[side]:
                    adu = packets[int(n) - 1].data[54:]
                    self.assertEqual(struct.unpack_from("!H", adu)[0], item["tid"])
                    self.assertEqual(adu[6], item["unit"])
                    if label in ("prior", "readback", "set"):
                        address, word, _ = item["expected"]
                        if side == "request":
                            self.assertEqual(struct.unpack_from("!H", adu, 8)[0], address)
                        if label == "set" or side == "response":
                            self.assertEqual(struct.unpack_from("!H", adu, len(adu) - 2)[0], word)
        companion = Reader(io.BytesIO(generated[NAME + ".untimed.pcapng"]))
        self.assertEqual(sum(p.ticks is None for p in companion.packets()), 3)
