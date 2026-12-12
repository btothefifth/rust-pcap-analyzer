"""Exercise the real capture subprocess lifecycle with a private, offline provider."""

import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scripts.make_fixtures import block, epb, eth, idb, ipv4, opt, shb, udp
from tools.schemas import Validator
from tools.tests.native import require_binary


def fixture(endian="<", counters=((4, 6), (5, 3))):
    def stats(values):
        return block(
            5,
            bytes(12)
            + b"".join(opt(code, struct.pack(endian + "Q", n), endian) for code, n in values)
            + opt(0, b"", endian),
            endian,
        )

    packet = eth(ipv4(udp(b"offline capture"), 17))
    return (
        shb(endian)
        + idb(1, 1024, e=endian)
        + epb(0, 1, packet, endian)
        + stats(((4, 4), (5, 1), (7, 1)))
        + epb(0, 2, packet, endian)
        + stats(counters)
    )


PROVIDER = """
import json,os,sys,time
from pathlib import Path
root = Path(__file__).parent
(root/"calls").write_text(json.dumps(sys.argv[1:]))
data = (root/"source").read_bytes()
for start in range(0, len(data), 13):
    os.write(1, data[start:start+13])
if os.getenv("HANG"):
    time.sleep(30)
sys.exit(int(os.getenv("PROVIDER_EXIT", "0")))
"""


@unittest.skipUnless(os.name == "posix", "private executable provider fixture")
class LiveCapture(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.binary = require_binary(self, "pcap-product")
        self.source = self.root / "source"
        self.source.write_bytes(fixture())
        self.provider = self.root / "dumpcap"
        self.provider.write_text(f"#!{sys.executable}\n" + PROVIDER)
        self.provider.chmod(0o700)
        self.flags = [
            "--allow-live-capture",
            "--interface",
            "test0",
            "--duration",
            "2",
            "--filter",
            "udp and port 12000",
        ]
        self.caps = [
            "--max-packets",
            "3",
            "--max-source-bytes",
            "4096",
            "--max-output-bytes",
            "131072",
        ]

    def live(self, name, expected=0, *, flags=None, caps=None, **env):
        path = self.root / name
        result = subprocess.run(
            [
                self.binary,
                "live",
                path,
                *(self.flags if flags is None else flags),
                *(self.caps if caps is None else caps),
            ],
            capture_output=True,
            timeout=5,
            env={**os.environ, "PATH": str(self.root), **env},
        )
        self.assertEqual(result.returncode, expected, result.stderr)
        if expected:
            self.assertEqual(result.stdout, b"")
            error = json.loads(result.stderr)["error"]
            if path.is_dir() and name != "existing":
                self.assertEqual(list(path.iterdir()), [])
            return error
        self.assertEqual(result.stdout, (path / "receipt.json").read_bytes())
        receipt = json.loads(result.stdout)
        schema = Path(__file__).resolve().parents[2] / "docs/schemas/live.v1.schema.json"
        self.assertEqual(Validator(json.loads(schema.read_bytes())).errors(receipt), [])
        return receipt

    def test_refusals_precede_opening_the_interface(self):
        for flags in (
            self.flags[1:],
            self.flags + ["--run-id", ""],
            self.flags[:-2],
            self.flags + ["--all-packets"],
            self.flags + ["--duration", "1"],
            self.flags + ["--register-map", "point.json"],
            self.flags + ["--format", "tlv"],
            self.flags[:-2] + ["--filter", " "],
            self.flags + ["--snaplen", "0"],
            self.flags + ["--buffer-mib", "5000"],
        ):
            self.live("unused", 2, flags=flags)
        for interface in (
            "-",
            "rpcap://remote/foo",
            "TCP@localhost:5555",
            "/tmp/pipe",
            "0",
            "--help",
        ):
            flags = self.flags.copy()
            flags[2] = interface
            self.live("unused", 2, flags=flags)
        self.assertFalse((self.root / "unused").exists())
        existing = self.root / "existing"
        existing.mkdir()
        (existing / "receipt.json").write_bytes(b"original")
        self.live("existing", 3)
        self.assertEqual((existing / "receipt.json").read_bytes(), b"original")
        self.assertFalse((self.root / "calls").exists())

    def test_exact_source_event_parity_and_last_counters(self):
        for order, name in (("<", "little"), (">", "big")):
            raw = fixture(order, ((4, 2**44 + 3), (5, 3)))
            self.source.write_bytes(raw)
            result = self.live(name)
            root = self.root / name
            self.assertEqual((root / "capture.pcapng").read_bytes(), raw)
            self.assertEqual(result["source_sha256"], hashlib.sha256(raw).hexdigest())
            self.assertEqual(result["statistics"]["isb_ifrecv"], str(2**44 + 3))
            self.assertEqual(result["statistics"]["isb_ifdrop"], "3")
            self.assertIsNone(result["statistics"]["isb_osdrop"])
            self.assertFalse(result["lossless_capture_established"])
            replay = subprocess.check_output(
                [self.binary, "analyze", self.source, *self.caps], timeout=5
            )
            self.assertEqual((root / "events.ndjson").read_bytes(), replay)
            self.assertEqual(
                result["last_event_sha256"], json.loads(replay.splitlines()[-1])["event_sha256"]
            )
            self.assertEqual(int(result["events_bytes"]), len(replay))
            self.assertEqual(int(result["events"]), len(replay.splitlines()))
            argv = json.loads((self.root / "calls").read_text())
            self.assertEqual(argv[argv.index("-f") + 1], "udp and port 12000")
            self.assertEqual(argv[argv.index("-i") + 1], "test0")
            self.assertIn("-p", argv)
            self.assertEqual(argv[argv.index("-a") + 1], "duration:2")
            self.assertEqual(argv[argv.index("-c") + 1], "3")

    def test_boundaries_and_provider_error_publish_nothing(self):
        result = self.live("first")
        caps = self.caps.copy()
        caps[1], caps[5] = result["packets"], result["events_bytes"]
        self.live("exact", caps=caps)
        self.live("short", 3, caps=caps[:-1] + [str(int(caps[-1]) - 1)])
        self.live("fewer", 4, caps=["--max-packets", "1", *self.caps[2:]])
        caps = self.caps.copy()
        caps[3] = result["source_bytes"]
        self.live("exact-source", caps=caps)
        caps[3] = str(int(caps[3]) - 1)
        self.live("short-source", 4, caps=caps)
        self.live("failed", 3, PROVIDER_EXIT="7")
        self.source.write_bytes(fixture()[:-3])
        self.live("cut", 4)
        self.source.write_bytes(fixture(counters=((4, 1), (4, 2))))
        self.assertEqual(self.live("duplicate", 4)["field"], "live_statistics")
        self.source.write_bytes(shb())
        self.live("no-idb", 4)
        self.source.write_bytes(fixture() + fixture())
        self.live("sections", 4)
        self.source.write_bytes(b"bad magic" + bytes(100))
        self.live("stalled", 4, HANG="1")

    def test_quiet_capture_leaves_missing_statistics_unknown(self):
        self.source.write_bytes(shb() + idb(1, 65535))
        result = self.live("quiet", flags=self.flags[:-2] + ["--all-packets"])
        self.assertIsNone(result["statistics"]["isb_ifdrop"])
        self.assertIsNone(result["statistics"]["statistics_record_offset"])
        self.assertEqual(result["packets"], "0")
        sample = Path(__file__).parent / "fixtures/schema_samples/live.v1.json"
        self.assertEqual(result, json.loads(sample.read_bytes()))
        self.assertNotIn("-f", json.loads((self.root / "calls").read_text()))
