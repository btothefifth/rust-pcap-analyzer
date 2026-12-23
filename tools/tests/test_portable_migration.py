"""Exercise the exact native evidence path with disposable, exclusively owned copies."""

import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import demo, qualify
from scripts import portable_migration as migration
from tools.desktop.investigation.common import Problem, canonical, digest, read
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.native import binary


def validator(name):
    return Validator(json.loads((ROOT / f"docs/schemas/{name}.schema.json").read_bytes()))


class Portable(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_demo_with_empty_home(self):
        out = subprocess.run(
            [sys.executable, "-B", "-m", "scripts.demo", "--bin", binary().parent],
            env=dict(HOME=str(self.root), TMPDIR=str(self.root), PATH=os.environ["PATH"]),
            cwd=ROOT,
            capture_output=True,
            check=True,
            timeout=150,
        )
        doc = json.loads(out.stdout)
        self.assertEqual(
            (doc["read_start_zero_based"], doc["iin"], doc["reproduced"]), (43981, 2192, 2)
        )
        self.assertNotEqual(doc["previous"], doc["snapshot"])
        self.assertEqual(list(self.root.iterdir()), [])
        with self.assertRaises(PermissionError):
            demo.offline("socket.connect", (None, ("192.0.2.1", 1)))

    def test_budget_boundaries(self):
        with (
            patch("scripts.demo.subprocess.check_output", return_value=b"1 .\n"),
            patch("scripts.demo.shutil.disk_usage") as disk,
        ):
            disk.return_value.free = demo.MIGRATION_SCRATCH_RESERVE + 1
            threshold = demo.DISK_CEILING - demo.MIGRATION_SCRATCH_RESERVE
            self.assertEqual(
                demo.preflight(binary().parent, self.root, threshold - 2), threshold - 1
            )
            with self.assertRaisesRegex(Problem, "disk_budget"):
                demo.preflight(binary().parent, self.root, threshold - 1)
        base = self.root / "source"
        base.mkdir()
        (base / "expected.json").write_text('{"sessions":{"target":1}}')
        for name in ("chain.json", "1.pcap"):
            (base / name).touch()
        with patch.object(demo, "FIXTURES", self.root):
            for n in (0, 1):
                (base / "2.pcap").write_bytes(bytes(demo.SOURCE_BYTES + n))
                dest = self.root / str(n)
                dest.mkdir()
                if n:
                    with self.assertRaisesRegex(Problem, "source_budget"):
                        demo.fixture(dest, "source")
                else:
                    self.assertEqual(demo.fixture(dest, "source"), 1)

    def test_benchmark_import_and_missing_capability(self):
        data = self.root / "bench.jsonl"
        row = dict(
            command="pcap-index",
            source="private",
            source_bytes=1000,
            seconds=0.123,
            exit=0,
            output_bytes=300,
            peak_rss_kib=1024,
        )
        data.write_bytes(canonical(row) + b"\n")
        self.assertEqual(
            qualify.benchmark_rows(data),
            dict(
                input_sha256=hashlib.sha256(data.read_bytes()).hexdigest(),
                samples=[
                    dict(
                        command="pcap-index",
                        source_bytes=1000,
                        seconds=0.123,
                        exit=0,
                        output_bytes=300,
                        peak_rss_kib=1024,
                    )
                ],
            ),
        )
        data.write_bytes(canonical(dict(row, seconds=True)))
        with self.assertRaisesRegex(Problem, "benchmark_metric"):
            qualify.benchmark_rows(data)
        report = {}
        with patch("scripts.qualify.subprocess.run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = b"test result: ok. 0 passed; 0 failed"
            with self.assertRaisesRegex(Problem, "probe_failed"):
                qualify.probes(binary(), self.root, report)
        self.assertEqual(report["native_tests"]["create_only"]["outcome"], "unsupported")

    def test_golden_inventory(self):
        path = ROOT / "tools/tests/fixtures/schema_samples/migration-manifest.v1.json"
        doc = read(path)
        self.assertEqual(canonical(doc) + b"\n", path.read_bytes())
        schema = validator("migration-manifest.v1")
        self.assertEqual(schema.errors(doc), [])
        self.assertCountEqual(
            [row["kind"] for row in doc["items"]],
            schema.root["properties"]["items"]["items"]["properties"]["kind"]["enum"],
        )
        self.assertTrue(schema.errors(dict(doc, items=[])))
        row = next(item for item in doc["items"] if item["original"])
        row["original"] = None
        self.assertTrue(schema.errors(doc))

    def test_copy_verify_activate_and_restore(self):
        folder = self.root
        with patch.object(socket.socket, "connect", side_effect=AssertionError("network")):
            ws, request, case, _ = demo.demonstrate(folder, binary().parent, qualify.extend)
        manager = migration.Rehearsal(folder, binary().parent)
        expected = qualify.observations(manager, request)
        manifest = migration.inventory(ws)
        self.assertEqual(validator("migration-manifest.v1").errors(manifest), [])
        self.assertIn(case["pin"], {pin["pin_sha256"] for pin in manifest["pins"]})
        self.assertTrue(all(pin["dependencies"] for pin in manifest["pins"]))
        (folder / "backup").mkdir()  # An attempt that stopped early can be repeated.
        backup = manager.prepare("backup")
        pointer = manager.pointer.read_bytes()
        obj = next(i for i in manifest["items"] if i["original"])
        file = backup.repo.path / obj["path"]
        before = file.read_bytes()
        file.write_bytes(bytes([before[0] ^ 1]) + before[1:])
        with self.assertRaisesRegex(Problem, "copy_mismatch") as changed:
            manager.activate("backup")
        self.assertEqual(changed.exception.artifact, obj["path"])
        self.assertEqual(manager.pointer.read_bytes(), pointer)
        file.write_bytes(before)

        package = next(i for i in manifest["items"] if i["kind"] == "case_package")
        path = folder / "backup/manifest"
        trimmed = dict(manifest, items=[i for i in manifest["items"] if i != package])
        path.write_bytes(canonical(trimmed))
        with self.assertRaisesRegex(Problem, "migration_mismatch") as missing:
            manager.activate("backup")
        self.assertEqual(missing.exception.artifact, package["path"])
        self.assertEqual(manager.pointer.read_bytes(), pointer)
        conflict = dict(obj, path="other", sha256=digest("second"))
        path.write_bytes(canonical(dict(manifest, items=[*manifest["items"], conflict])))
        with self.assertRaisesRegex(Problem, "conflicting_binding"):
            manager.activate("backup")
        self.assertEqual(manager.pointer.read_bytes(), pointer)
        path.write_bytes(canonical(manifest))

        manager.activate("backup")
        self.assertEqual(qualify.observations(manager, request), expected)
        qualify.verify_case(manager.current(), request, case)
        revision = read(manager.pointer)
        mappings = migration.resolve(folder / "backup", revision)
        self.assertTrue(mappings)
        for entry in mappings.values():
            row = entry["mapping"]
            self.assertEqual(validator("locator-mapping.v1").errors(row), [])
            self.assertNotEqual(row["original"]["version"], row["destination"]["version"])
        self.wrong_reindex(backup, mappings)

        mapping = folder / "backup/mappings"
        raw = mapping.read_bytes()
        mapping.write_bytes(raw[:-1] + b"x")
        with patch.object(migration, "generation", side_effect=AssertionError("read too soon")):
            with self.assertRaisesRegex(Problem, "seal_mismatch") as damaged:
                manager.current()
        self.assertEqual(damaged.exception.artifact, "mappings")
        mapping.write_bytes(raw)
        manager.prepare("restore")
        manager.activate("restore")
        newest = migration.resolve(folder / "restore", read(manager.pointer))
        self.assertEqual(newest.keys(), mappings.keys())
        for key in mappings:
            restored = newest[key]["mapping"]
            self.assertEqual(restored["original"], mappings[key]["mapping"]["original"])
            self.assertEqual(restored["destination"]["store"], "restore")
        qualify.verify_case(manager.current(), request, case)
        self.assertEqual(qualify.observations(manager, request), expected)

        key = digest(obj["original"])
        changed = migration.mapped_path(folder / "restore", newest[key])
        other = folder / "replacement"
        other.write_bytes(changed.read_bytes())
        other.replace(changed)
        with self.assertRaisesRegex(Problem, "source_read_failed"):
            qualify.observations(manager, request)
        self.assertFalse(list((folder / "restore").rglob("quarantine/*")))
        manager.rollback()
        self.assertEqual(manager.pointer.read_bytes(), pointer)
        self.assertEqual(qualify.observations(manager, request), expected)
        self.assertEqual(migration.inventory(ws), manifest)

    def wrong_reindex(self, ws, mappings):
        (data,) = [
            d for d in migration.datasets(ws.repo, ws.repo.load()) if d["projection"] is None
        ]
        run = data["directory"] / data["runs"]["0"]
        receipt = read(run / "receipt.json")
        self.assertIsNone(receipt["capture_point"]["declared"])
        original = receipt["object"]
        entry = mappings[digest(original)]
        source = migration.mapped_path(self.root / "backup", entry)
        for n, (obj, point) in enumerate(
            ((entry["mapping"]["destination"], None), (original, original["key"]))
        ):
            fresh = migration.index_copy(ws, source, self.root / str(n), obj, point)
            self.assertNotEqual(
                receipt["capture_point"]["sha256"],
                read(fresh / "receipt.json")["capture_point"]["sha256"],
            )

            def sessions(directory):
                return [
                    json.loads(r)["identity"]
                    for r in (directory / "sessions.ndjson").read_bytes().splitlines()
                ]

            self.assertNotEqual(sessions(run), sessions(fresh))
            with self.assertRaisesRegex(Problem, "reindex_identity"):
                migration.compare_reindex(run, fresh)
