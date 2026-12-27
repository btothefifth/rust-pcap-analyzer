"""Quick preview independently bounds the capture, ledger pages and selected replay."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from scripts.bench_index import generate
from scripts.fixture_builder import ethernet, ipv4, pcap, udp
from tools.desktop import quick
from tools.desktop.investigation.common import digest
from tools.desktop.preview_pages import PAGE, Pages, seal
from tools.desktop.resources import ResourceGuard, WorkerStopped, publish_state
from tools.desktop.server import Handler, Manager
from tools.tests import ROOT
from tools.tests.native import require_binary


class QuickPreview(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.engine = require_binary(
            self, "pcap-product.exe" if os.name == "nt" else "pcap-product"
        )

    def test_large_source_pages_and_selective_replay(self):
        path = self.root / "large.pcap"
        expected = generate(path, 17, "large")
        manager = Manager(self.root, self.root / "workspace", self.engine, disk_budget=384 << 20)
        self.addCleanup(manager.close)
        job = manager.start(path.name, "rust", "ics-full", "quick")["id"]
        folder = manager.path(job)
        self.assertEqual(manager.children[job].wait(timeout=45), 0, manager.status(job))
        status = manager.status(job)
        self.assertEqual(status["source_binding"], "native_index_verified")
        self.assertEqual(status["packets"], str(expected["packets"]))
        self.assertEqual(status["source_sha256"], quick.sha(path))
        self.assertLessEqual(status["first_page_seconds"], status["indexed_seconds"])
        pin = status["preview"]["snapshot"]
        prefix = digest(json.loads((folder / "prefix.json").read_bytes()))
        self.assertEqual(prefix, status["prefix_snapshot"])
        handler = SimpleNamespace(server=SimpleNamespace(manager=manager))
        query = dict(job=job, snapshot=prefix, frame="1")
        first = Handler.route(handler, "/api/quick", query, False)
        with self.assertRaisesRegex(ValueError, "preview unavailable"):
            Handler.route(handler, "/api/decode", query, True)
        with self.assertRaisesRegex(ValueError, "preview unavailable"):
            Handler.route(handler, "/api/quick", dict(query, snapshot="0" * 64), False)
        self.assertEqual(first["scope"], "record_prefix")
        self.assertIsNone(first["rows"][0]["session"])
        with self.assertRaisesRegex(ValueError, "provisional"):
            quick.page(folder, path, prefix, view="sessions")
        native = quick.page(folder, path, pin, frame="1")["rows"][0]
        self.assertEqual(native["hex"], first["rows"][0]["hex"])
        self.assertEqual(quick.decode(manager, job, pin, native["session"])["packets"], 8)
        end = quick.page(folder, path, pin, after=str(expected["packets"] - 2))
        self.assertEqual(end["next"], status["packets"])
        self.assertEqual(len(end["rows"]), 2)
        self.assertFalse(end["has_more"])
        self.assertTrue(quick.page(folder, path, pin, unassigned=True)["rows"])
        # The last range entry lies beyond page 1. Damage there must fail that
        # lookup without requiring any read of that page to inspect frame 1.
        ranges = next((folder / "ledger/runs").glob("*/range-index.bin"))
        last = 10 + (expected["packets"] - 1) * quick._PACKET.size
        self.assertGreater(last, PAGE)
        with ranges.open("r+b") as file:
            file.seek(last)
            file.write(bytes(8))
        self.assertEqual(quick.page(folder, path, pin, frame="1")["rows"][0], native)
        with self.assertRaisesRegex(ValueError, "page changed"):
            quick.page(folder, path, pin, frame=status["packets"])
        with self.assertRaisesRegex(ValueError, "ledger digest changed"):
            quick.decode(manager, job, pin, native["session"])
        (folder / "directory.bin.pages").write_bytes(bytes(32))
        with self.assertRaisesRegex(ValueError, "digest changed"):
            quick.page(folder, path, pin, frame="1")

    def test_cancel_after_first_page(self):
        path = self.root / "early.pcap"
        generate(path, 1, "large")
        folder = self.root / "early"
        folder.mkdir()

        def cancel(info):
            self.assertTrue(info["provisional"])
            pin = info["snapshot"]
            rows = quick.page(folder, path, pin)["rows"]
            self.assertEqual(len(rows), 100)
            self.assertFalse((folder / "preview.json").exists())
            guard.stop()

        with ResourceGuard(folder, 128 << 20, 15) as guard:
            with self.assertRaisesRegex(WorkerStopped, "cancelled"):
                quick.build(folder, path, self.engine, guard, cancel)
        self.assertFalse((folder / "ledger").exists())
        pin = digest(json.loads((folder / "prefix.json").read_bytes()))
        with path.open("r+b") as stream:
            stream.seek(40)
            stream.write(b"\xff" * 6)
        with self.assertRaisesRegex(ValueError, "record changed"):
            quick.page(folder, path, pin, frame="1")

    def test_artifact_larger_than_document_budget(self):
        artifact = self.root / "sparse.bin"
        with artifact.open("xb") as stream:
            stream.seek((16 << 20) - 2)
            stream.write(b"test")
        with ResourceGuard(self.root, 128 << 20, 15) as guard:
            info = seal(self.root, artifact, guard, (artifact.stat().st_size, quick.sha(artifact)))
        data = Pages(self.root, artifact, info)
        self.assertEqual(data.read((16 << 20) - 2, 4), b"test")
        with self.assertRaisesRegex(ValueError, "ledger range"):
            data.read(0, PAGE + 1)

    def test_many_connections_within_two_minutes(self):
        """All of them are open at the same time, because none was silent for long."""
        count, ends = 17_000, (b"\x0a\0\0\1", b"\x0a\0\0\2")
        source, folder = self.root / "many.pcap", self.root / "many"
        packets = (ethernet(ipv4(udp(b"", *ends, 1024 + n, 9), 17, *ends)) for n in range(count))
        source.write_bytes(pcap(packets, lambda n: (1_700_000_000 + n // 1000, 0)))
        folder.mkdir()
        with ResourceGuard(folder, 384 << 20, 60) as guard:
            info = quick.build(folder, source, self.engine, guard)
        self.assertEqual((info["packets"], info["sessions"]), (str(count), str(count)))

    def test_legacy_whole_file_snapshot(self):
        source = ROOT / "fixtures/semantics/modbus_fc23_split.pcap"
        folder = self.root / "legacy"
        folder.mkdir()
        with ResourceGuard(folder, 128 << 20, 15) as guard:
            info = quick.build(folder, source, self.engine, guard)
        new = quick.page(folder, source, info["snapshot"], frame="1")["rows"][0]
        manifest = json.loads((folder / "preview.json").read_bytes())
        del manifest["pages"]
        manifest["directory"] = quick.sha(folder / "directory.bin")
        publish_state(folder / "preview.json", manifest)
        pin = digest(manifest)
        self.assertEqual(quick.page(folder, source, pin, frame="1")["rows"][0], new)
        self.assertEqual(len(quick.page(folder, source, pin, session_id=new["session"])["rows"]), 7)
