"""A quiet live exchange is provisional even after its response has arrived."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scripts.check_live import limits, live_events, watched
from scripts.fixture_builder import modbus_adu
from scripts.make_fixtures import epb, idb, shb
from scripts.product_fixtures import conversation_packets
from tools.tests.native import require_binary

PROVIDER = """
from pathlib import Path
import os,time
root=Path(__file__).parent
os.write(1,(root/"first").read_bytes())
end=time.monotonic()+6
while not (root/"release").exists():
    if time.monotonic()>end: raise SystemExit(3)
    time.sleep(0.01)
os.write(1,(root/"later").read_bytes())
raise SystemExit(int(os.environ["PROVIDER_EXIT"]))
"""


def exchange():
    request = modbus_adu(bytes.fromhex("03 abcd 0002"))
    response = modbus_adu(bytes.fromhex("03 04 1234 5678"))
    packets = conversation_packets(
        [(True, request), (False, response), (False, response)], 502, close=False
    )
    records = [epb(0, i, p, "<") for i, p in enumerate(packets, 1)]
    return shb("<") + idb(1, 1024, e="<") + b"".join(records[:-1]), records[-1]


class Preview(unittest.TestCase):
    def setUp(self):
        self.binary = require_binary(self, "pcap-product")
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.directory = self.root / "run"
        self.first, self.later = exchange()

    def preview(self, *flags, success=True):
        result = subprocess.run(
            [self.binary, "preview", self.directory, *(flags or limits(8))],
            capture_output=True,
            timeout=3,
        )
        self.assertEqual(result.returncode == 0, success, result.stderr)
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertTrue(
            all(
                r["provisional"] is True
                and r["schema"] == "pcap-evidence.live-preview.v1"
                and r["kind"] == "preview.event"
                and r["data"]["kind"] not in {"capture.complete", "capture.aborted"}
                for r in (rows[:-1] if success else rows)
            )
        )
        if success:
            self.assertEqual(rows[-1]["kind"], "preview.end")
            self.assertIs(rows[-1]["provisional"], True)
            self.assertEqual(int(rows[-1]["data"]["events"]), len(rows) - 1)
        return result.stdout, rows

    @unittest.skipUnless(os.name == "posix", "private executable provider fixture")
    def test_quiet_prefix_can_be_superseded_or_fail(self):
        (self.root / "first").write_bytes(self.first)
        (self.root / "later").write_bytes(self.later)
        provider = self.root / "dumpcap"
        provider.write_text(f"#!{sys.executable}\n" + PROVIDER)
        provider.chmod(0o700)
        release = self.root / "release"
        for code in (0, 3):
            self.directory = self.root / f"run-{code}"
            release.unlink(missing_ok=True)
            command = [
                self.binary,
                "live",
                self.directory,
                "--interface",
                "test0",
                "--allow-live-capture",
                "--all-packets",
                "--duration",
                "9",
                "--flush-records",
                *limits(8),
            ]
            env = {**os.environ, "PROVIDER_EXIT": str(code), "PATH": str(self.root)}
            log = self.root / f"watch-{code}.ndjson"
            with (
                self.subTest(provider_exit=code),
                watched(self.directory, log, 8, timeout=3 if code else 8) as (monitor, observe),
                subprocess.Popen(
                    command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE
                ) as proc,
            ):
                try:
                    with live_events(proc, self.directory) as wait:
                        wait(lambda e: e["kind"] == "packet.observed", 3, 5)
                        observe(
                            lambda r: r["provisional"] and r["event_kind"] == "packet.observed",
                            2,
                            5,
                        )
                        previous = (self.directory / "events.ndjson.partial").read_bytes()
                        self.assertNotIn(b"read_mapping", previous)
                        _, rows = self.preview()
                        replay = subprocess.check_output(
                            [self.binary, "analyze", self.root / "first", *limits(8)], timeout=3
                        )
                        self.assertEqual(
                            [r["data"] for r in rows[:-1]],
                            [json.loads(line)["event"] for line in replay.splitlines()[:-1]],
                        )
                        terminal = rows[-1]["data"]
                        self.assertEqual(
                            terminal["source_sha256"], hashlib.sha256(self.first).hexdigest()
                        )
                        self.assertEqual(int(terminal["source_bytes"]), len(self.first))
                        self.assertEqual(int(terminal["packets"]), 5)
                        values = [
                            r["data"]["data"]["read_mapping"]
                            for r in rows[:-1]
                            if "read_mapping" in r["data"]["data"]
                        ]
                        self.assertEqual(
                            [v["starting_address_zero_based"] for v in values], [0xABCD]
                        )
                        self.assertIsNone(proc.poll())
                        self.assertFalse((self.directory / "receipt.json").exists())
                finally:
                    release.touch()
                output, err = proc.communicate(timeout=4)
                self.assertEqual(proc.returncode == 0, code == 0, err)
                _, detail = monitor.communicate(timeout=5)
                self.assertEqual(monitor.returncode, 1 if code else 0, detail)
                if code:
                    self.assertEqual(
                        detail, b"live watch failed: invalid recording or I/O failure\n"
                    )
                shown = [json.loads(line) for line in log.read_bytes().splitlines()]
                self.assertEqual(sum(r["kind"] == "watch.verified" for r in shown), int(code == 0))
                self.assertEqual(shown[-1]["provisional"], bool(code))
            self.assertEqual((self.directory / "receipt.json").exists(), code == 0)
            self.preview(success=False)
            if code:
                self.assertEqual(output, b"")
                continue
            recorded = (self.directory / "events.ndjson").read_bytes()
            self.assertTrue(recorded.startswith(previous))
            self.assertNotIn(b"read_mapping", recorded)
            self.assertIn(b'"ambiguous"', recorded)
            source = self.directory / "capture.pcapng"
            self.assertEqual(source.read_bytes(), self.first + self.later)
            self.assertEqual(
                recorded,
                subprocess.check_output([self.binary, "analyze", source, *limits(8)], timeout=4),
            )

    def test_commit_marker_wins_while_a_partial_name_still_exists(self):
        self.directory.mkdir()
        source = self.directory / "capture.pcapng.partial"
        source.write_bytes(self.first)
        self.preview()
        (self.directory / "receipt.json").write_bytes(b"{}")
        data, _ = self.preview(success=False)
        self.assertEqual(data, b"")
        self.assertEqual(source.read_bytes(), self.first)

    def test_budget_and_incomplete_prefix(self):
        self.directory.mkdir()
        source = self.directory / "capture.pcapng.partial"
        source.write_bytes(self.first)
        data, _ = self.preview(
            "--max-source-bytes",
            str(len(self.first)),
            "--max-packets",
            "5",
            "--max-output-bytes",
            "1048576",
        )
        self.assertEqual(
            data,
            self.preview(
                "--max-source-bytes",
                str(len(self.first)),
                "--max-packets",
                "5",
                "--max-output-bytes",
                str(len(data)),
            )[0],
        )
        for flag, n in (
            ("--max-packets", 4),
            ("--max-output-bytes", len(data) - 1),
            ("--max-source-bytes", len(self.first) - 1),
        ):
            caps = limits(8)
            caps[caps.index("--max-source-bytes") + 1] = str(len(self.first))
            caps[caps.index(flag) + 1] = str(n)
            limited, _ = self.preview(*caps, success=False)
            if flag == "--max-output-bytes":
                self.assertEqual(limited, b"".join(data.splitlines(keepends=True)[:-1]))
        lines = data.splitlines(keepends=True)
        prefix = b"".join(lines[:-2])
        short, _ = self.preview(
            "--max-source-bytes",
            str(len(self.first)),
            "--max-packets",
            "5",
            "--max-output-bytes",
            str(len(prefix) + len(lines[-2]) - 1),
            success=False,
        )
        self.assertEqual(short, prefix)
        for tail in (self.later[:2], self.later[:-1]):
            source.write_bytes(self.first + tail)
            self.preview(success=False)
        self.assertEqual(list(self.directory.iterdir()), [source])
