"""Admit a completed local recording through the real workspace CLI."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from threading import Event
from unittest.mock import patch

from scripts.make_fixtures import epb, eth, idb, ipv4, shb, udp
from tools.desktop.investigation import integrity, repository
from tools.desktop.investigation.common import Problem, digest
from tools.desktop.workspace import Workspace
from tools.product import live
from tools.schemas import Validator
from tools.tests import ROOT, test_live
from tools.tests.native import require_binary


def listed_first(order):
    """Make the disk list the stored input versions in this order."""
    real = Path.iterdir

    def iterdir(path):
        found = list(real(path))
        return iter(
            sorted(found, key=lambda p: order.index(p.name)) if path.name == "datasets" else found
        )

    return patch.object(Path, "iterdir", iterdir)


class DescriptorPublication(unittest.TestCase):
    def setUp(self):
        root = self.enterContext(tempfile.TemporaryDirectory())
        self.repo = repository.Repository(root)
        self.repo.prepare()
        self.repo.commit(repository.initial())
        self.generation = digest("generation")
        self.staged = self.repo.path / "work" / self.generation
        self.staged.mkdir()
        self.receipt = json.loads(
            (ROOT / "tools/tests/fixtures/schema_samples/live.v1.json").read_bytes()
        )

    def publish(self, manifest, receipt=None):
        return repository._publish(
            self.repo,
            manifest,
            "input",
            dict(generation=self.generation),
            receipt,
            Event(),
            self.staged if receipt is None else None,
        )

    def test_readback_failure_after_commit_keeps_the_published_artifacts(self):
        for receipt in (None, self.receipt):
            manifest = self.repo.load()
            with (
                patch.object(self.repo, "published", side_effect=OSError("readback")),
                self.assertRaisesRegex(OSError, "readback"),
            ):
                self.publish(manifest, receipt)
            current = self.repo.dataset(self.repo.load()["inputs"]["input"])
            self.assertTrue(current["directory"].is_dir())
            self.assertEqual("live" in current, receipt is not None)

    def test_interrupted_upgrade_reuses_only_an_identical_sealed_descriptor(self):
        self.publish(self.repo.load())
        before = self.repo.load()
        attempt = self.repo.load()
        with (
            patch.object(self.repo, "before_publish", side_effect=OSError("interrupted")),
            patch.object(self.repo, "published", side_effect=OSError("readback")),
            self.assertRaisesRegex(OSError, "readback"),
        ):
            self.publish(attempt, self.receipt)
        orphan = self.repo.path / "datasets" / attempt["inputs"]["input"] / "descriptor.json"
        original = orphan.read_bytes()
        orphan.write_bytes(b"{}")
        with self.assertRaisesRegex(Problem, "identity_mismatch"):
            self.publish(self.repo.load(), self.receipt)
        self.assertEqual(orphan.read_bytes(), b"{}")
        orphan.write_bytes(original)

        sync = os.fsync

        def interrupted(fd):
            if os.path.samestat(os.fstat(fd), orphan.stat()):
                raise OSError("descriptor sync")
            sync(fd)

        with (
            patch("os.fsync", side_effect=interrupted),
            self.assertRaisesRegex(OSError, "descriptor sync"),
        ):
            self.publish(self.repo.load(), self.receipt)
        self.assertEqual(self.repo.load(), before)
        self.assertEqual(orphan.read_bytes(), original)
        with (
            patch.object(self.repo, "before_publish", side_effect=OSError("interrupted")),
            self.assertRaisesRegex(OSError, "interrupted"),
        ):
            self.publish(self.repo.load(), self.receipt)
        self.assertEqual(orphan.read_bytes(), original)
        self.assertEqual(self.repo.load(), before)
        self.assertTrue(self.publish(self.repo.load(), self.receipt)["changed"])
        self.assertEqual(self.repo.load(), attempt)
        self.assertNotIn("live", self.repo.dataset(before["inputs"]["input"]))
        self.assertTrue(self.staged.is_dir())


@unittest.skipUnless(os.name == "posix", "private executable provider fixture")
class WorkspaceLive(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.captures = self.root / "captures"
        self.request = dict(path="station/morning")
        self.directory = self.captures / self.request["path"]
        self.directory.parent.mkdir(parents=True)
        self.ws = self.root / "workspace"
        self.pointer = self.ws / "investigation/current"
        self.product = require_binary(self, "pcap-product")
        provider = self.root / "dumpcap"
        provider.write_text(f"#!{sys.executable}\n" + test_live.PROVIDER)
        provider.chmod(0o700)
        self.record(test_live.fixture())
        self.cli("init")

    def record(self, data):
        (self.root / "source").write_bytes(data)
        output = subprocess.check_output(
            [
                self.product,
                "live",
                self.directory,
                "--allow-live-capture",
                "--interface",
                "test0",
                "--all-packets",
                "--duration",
                "2",
                "--max-packets",
                "3",
                "--max-source-bytes",
                "4096",
                "--max-output-bytes",
                "131072",
            ],
            env={"PATH": str(self.root)},
            timeout=5,
        )
        self.receipt = json.loads(output)

    def cli(self, operation, body=None, *, error=None):
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "tools.desktop.workspace",
                "--workspace",
                self.ws,
                "--capture-root",
                self.captures,
                "--bin-dir",
                self.product.parent,
                "--disk-bytes",
                str(256 << 20),
                operation,
                json.dumps(body or {}),
            ],
            cwd=ROOT,
            capture_output=True,
            timeout=10,
        )
        if error:
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(result.stdout, b"")
            failure = json.loads(result.stderr)
            self.assertEqual(failure["error"], error, failure)
            return failure
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_import_retry_and_query_without_original_recording(self):
        first = self.cli("import", self.request)
        self.assertTrue(first["changed"])
        before = self.pointer.read_bytes()
        again = self.cli("import", self.request)
        self.assertEqual(again, dict(first, changed=False))
        source = self.request["path"] + "/capture.pcapng"
        # Only an explicit directory request requires the live recording.
        (self.directory / "receipt.json").unlink()
        self.assertEqual(self.cli("import", dict(path=source)), again)
        self.assertEqual(self.pointer.read_bytes(), before)
        self.directory.rename(self.root / "archived")
        snapshot = self.cli("refresh")
        (entry,) = snapshot["inputs"]
        self.assertEqual(entry["capture_point"], dict(store="local", key=source, version="v1"))
        self.assertEqual(entry["epoch"], self.receipt["source_sha256"])
        result = self.cli("query", dict(snapshot=snapshot["snapshot"], transport="udp"))
        (session,) = result["sessions"]
        self.assertEqual(session["frame_count"], "2")
        view = self.cli("quality", dict(snapshot=snapshot["snapshot"]))
        spec = ROOT / "docs/schemas/quality-view.v1.schema.json"
        self.assertEqual(Validator(json.loads(spec.read_bytes())).errors(view), [])
        self.assertEqual(view["provider_counters"], "unavailable")
        (member,) = view["receipt"]["members"]
        observed = member["live"]
        self.assertEqual(observed["receipt_sha256"], digest(self.receipt))
        self.assertEqual(observed["last_event_sha256"], self.receipt["last_event_sha256"])
        self.assertEqual((observed["section"], observed["interface"]), (0, 0))
        self.assertEqual(observed["counter_status"], "reported")
        self.assertFalse(observed["lossless_capture_established"])
        self.assertEqual(observed["statistics"], self.receipt["statistics"])
        self.assertEqual(observed["statistics"]["isb_ifdrop"], "3")
        self.assertIsNone(observed["statistics"]["isb_osdrop"])

    def test_file_first_then_verified_directory_keeps_both_snapshot_bindings(self):
        source = self.request["path"] + "/capture.pcapng"
        first = self.cli("import", dict(path=source))
        before = dict(snapshot=self.cli("refresh")["snapshot"])
        raw = self.cli("quality", before)
        self.assertNotIn("live", raw["receipt"]["members"][0])
        again = self.cli("import", self.request)
        self.assertTrue(again["changed"])
        self.assertEqual(first["input"], again["input"])
        after = dict(snapshot=self.cli("refresh")["snapshot"])
        self.assertNotEqual(before, after)
        self.assertEqual(len(list(self.ws.glob("investigation/work/*/sources/0.pcap"))), 1)
        self.assertEqual(self.cli("quality", before), raw)
        view = self.cli("quality", after)
        self.assertEqual(view["entry"], raw["entry"])
        self.assertEqual(view["rows"], raw["rows"])
        self.assertNotEqual(view["receipt"]["key"], raw["receipt"]["key"])
        self.assertIn("live", view["receipt"]["members"][0])
        repo = repository.Repository(self.ws)
        manifest = repo.load()
        manifest["snapshots"][after["snapshot"]] = manifest["snapshots"][before["snapshot"]]
        with self.assertRaisesRegex(Problem, "snapshot_mismatch"):
            repo.open_snapshot(manifest, after["snapshot"])

    def test_discarding_the_file_import_keeps_the_captures_of_the_verified_one(self):
        """Both snapshots share one copy of the captures. Neither the order in which the disk
        lists their descriptors nor an interrupted import may decide what goes."""
        source = self.request["path"] + "/capture.pcapng"
        self.cli("import", dict(path=source))
        old = self.cli("refresh")["snapshot"]
        repo = repository.Repository(self.ws)
        first = repo.load()["inputs"]
        self.cli("import", self.request)
        new = self.cli("refresh")["snapshot"]
        (key, verified), (_, raw) = *repo.load()["inputs"].items(), *first.items()
        expected = {pin: self.cli("query", dict(snapshot=pin)) for pin in (old, new)}
        for reverse in (False, True):
            order = sorted((raw, verified), reverse=reverse)
            with self.subTest(order=order), listed_first(order):
                copy = self.root / f"copy-{reverse}"
                shutil.copytree(self.ws, copy)
                workspace = Workspace(copy, self.captures, self.product.parent)
                rows = workspace.call("snapshots", {})["snapshots"]
                size = {row["snapshot"]: row["only_here_bytes"] for row in rows}
                descriptor = copy / "investigation/datasets" / raw / "descriptor.json"
                # Only the small description belongs to the old snapshot alone.
                self.assertEqual(size[old], descriptor.stat().st_size)
                result = workspace.call("discard-snapshots", dict(snapshots=[old]))
                self.assertEqual(result["generations"], 0)
                self.assertFalse(descriptor.exists())
                self.assertEqual(workspace.call("query", dict(snapshot=new)), expected[new])
                self.assertEqual(integrity.damage(workspace.repo), [])

                # The other way round: the import that made the second version never finished.
                copy = self.root / f"interrupted-{reverse}"
                shutil.copytree(self.ws, copy)
                workspace = Workspace(copy, self.captures, self.product.parent)
                state = workspace.repo.load()
                state["inputs"] = {key: raw}
                del state["snapshots"][new]
                state["current_snapshot"] = old
                workspace.repo.commit(state)
                workspace.call("discard-snapshots", dict(snapshots=[]))
                self.assertFalse((copy / "investigation/datasets" / verified).exists())
                self.assertEqual(integrity.damage(workspace.repo), [])
                self.assertEqual(workspace.call("query", dict(snapshot=old)), expected[old])

    def test_same_source_different_live_receipts_are_scoped_to_object_versions(self):
        first = self.cli("import", self.request)
        before = self.pointer.read_bytes()
        marker = self.directory / "receipt.json"
        changed = dict(self.receipt, interface="test1")
        marker.write_text(json.dumps(changed))
        for request in (self.request, dict(self.request, capture_point="other")):
            issue = self.cli("import", request, error="source_mismatch")
            self.assertEqual(issue["field"], "live_receipt")
            self.assertEqual(self.pointer.read_bytes(), before)
        shutil.copytree(self.directory, self.directory.with_name("noon"))
        second = self.cli("import", dict(path="station/noon"))
        pin = self.cli("refresh")["snapshot"]
        for result, receipt in ((first, self.receipt), (second, changed)):
            view = self.cli("quality", dict(snapshot=pin, input=result["input"]))
            self.assertEqual(
                view["receipt"]["members"][0]["live"]["receipt_sha256"], digest(receipt)
            )

    def test_no_statistics_block_keeps_offset_and_counters_unknown(self):
        self.directory = self.captures / "no-stats"
        packet = eth(ipv4(udp(b"offline capture"), 17))
        self.record(shb() + idb(1, 1024) + epb(0, 1, packet))
        self.cli("import", dict(path="no-stats"))
        view = self.cli("quality", dict(snapshot=self.cli("refresh")["snapshot"]))
        observed = view["receipt"]["members"][0]["live"]
        self.assertEqual(observed["counter_status"], "unavailable")
        stats = observed["statistics"]
        self.assertIsNone(stats["statistics_record_offset"])
        for key in ("isb_ifrecv", "isb_ifdrop", "isb_filteraccept", "isb_osdrop", "isb_usrdeliv"):
            self.assertIsNone(stats[key])

    def test_missing_counters_zero_and_u64_survive_without_adding_statistics_blocks(self):
        for name, counters, expected in (
            ("empty", (), (None, None, "unavailable")),
            ("zero", ((5, 0), (7, 2**64 - 1)), ("0", str(2**64 - 1), "reported")),
        ):
            self.directory = self.captures / name
            self.record(test_live.fixture(counters=counters))
            result = self.cli("import", dict(path=name))
            request = dict(snapshot=self.cli("refresh")["snapshot"], input=result["input"])
            observed = self.cli("quality", request)["receipt"]["members"][0]["live"]
            stats = observed["statistics"]
            self.assertEqual(
                (stats["isb_ifdrop"], stats["isb_osdrop"], observed["counter_status"]), expected
            )

    def test_changed_stored_statistics_are_rejected_on_quality_reopen(self):
        self.cli("import", self.request)
        request = dict(snapshot=self.cli("refresh")["snapshot"])
        (stored,) = self.ws.glob("investigation/work/*/sources/0.pcap")
        raw = bytearray(stored.read_bytes())
        raw[int(self.receipt["statistics"]["statistics_record_offset"]) + 24] ^= 1
        stored.write_bytes(raw)
        error = self.cli("quality", request, error="input_damaged")
        (damaged,) = error["damaged_inputs"][0]["files"]
        self.assertEqual(damaged["file"], "sources/0.pcap")

    def test_retry_checks_all_three_files_and_stored_source(self):
        self.cli("import", self.request)
        before = self.pointer.read_bytes()
        for name in ("receipt.json", "events.ndjson", "capture.pcapng"):
            with self.subTest(name=name):
                file = self.directory / name
                original = file.read_bytes()
                file.unlink()
                issue = self.cli("import", self.request, error="incomplete_live_recording")
                self.assertEqual(issue["artifact"], name)
                if name == "receipt.json":
                    file.write_text(json.dumps(dict(self.receipt, source_sha256="0" * 64)))
                else:
                    file.write_bytes(bytes([original[0] ^ 1]) + original[1:])
                self.cli("import", self.request, error="invalid_live_recording")
                file.write_bytes(original)
        (stored,) = self.ws.glob("investigation/work/*/sources/0.pcap")
        stored.write_bytes(b"changed")
        issue = self.cli("import", self.request, error="input_damaged")
        self.assertEqual(issue["damaged_inputs"][0]["files"][0]["file"], "sources/0.pcap")
        self.assertEqual(self.pointer.read_bytes(), before)

    def test_new_valid_recording_cannot_reuse_an_object_version(self):
        self.cli("import", dict(self.request, capture_point="first"))
        before = self.pointer.read_bytes()
        self.directory.rename(self.root / "archived")
        self.record(test_live.fixture(">"))
        issue = self.cli(
            "import", dict(self.request, capture_point="other"), error="source_mismatch"
        )
        self.assertEqual(issue["field"], "object_version")
        self.assertEqual(self.pointer.read_bytes(), before)

    def test_an_old_snapshot_keeps_the_receipt_and_the_bytes_of_a_removed_recording(self):
        key = self.cli("import", self.request)["input"]
        old = self.cli("refresh")["snapshot"]
        shutil.copytree(self.directory, self.directory.with_name("noon"))
        self.cli("import", dict(path="station/noon"))
        self.cli("remove-inputs", dict(inputs=[key]))
        self.cli("refresh")
        before = self.pointer.read_bytes()
        original = self.root / "original"
        shutil.copytree(self.directory, original)
        marker = self.directory / "receipt.json"
        marker.write_text(json.dumps(dict(self.receipt, interface="test1")))
        other = dict(self.request, capture_point="other")
        for request in (self.request, other):
            issue = self.cli("import", request, error="source_mismatch")
            self.assertEqual(issue["field"], "live_receipt")
        shutil.rmtree(self.directory)
        self.record(test_live.fixture(">"))
        # Neither as a recording nor as a file does the name get other bytes.
        source = dict(other, path=self.request["path"] + "/capture.pcapng")
        for request in (other, source):
            issue = self.cli("import", request, error="source_mismatch")
            self.assertEqual(issue["field"], "object_version")
        self.assertEqual(self.pointer.read_bytes(), before)
        replaced = self.root / "replaced"
        self.directory.rename(replaced)
        original.rename(self.directory)
        # As a file the same bytes say nothing about a receipt, and later they do.
        self.assertTrue(self.cli("import", source)["changed"])
        self.assertTrue(self.cli("import", other)["changed"])
        self.cli("remove-inputs", dict(inputs=[self.cli("import", other)["input"]]))
        self.assertEqual(self.cli("discard-snapshots", dict(snapshots=[old]))["freed_names"], 1)
        shutil.rmtree(self.directory)
        replaced.rename(self.directory)
        self.assertTrue(self.cli("import", other)["changed"])
        self.assertTrue(self.cli("verify-workspace")["intact"])

    def test_confined_regular_members_and_no_gaps(self):
        before = self.pointer.read_bytes()
        self.cli("import", dict(self.request, gaps=[1]), error="invalid_request")
        (self.captures / "alias").symlink_to(self.directory)
        self.cli("import", dict(path="alias"), error="path_outside_root")
        for name in ("receipt.json", "events.ndjson", "capture.pcapng"):
            with self.subTest(name=name):
                file = self.directory / name
                outside = file.rename(self.root / name)
                file.symlink_to(outside)
                self.cli("import", self.request, error="path_outside_root")
                file.unlink()
                outside.rename(file)
        events = self.directory / "events.ndjson"
        events.unlink()
        os.mkfifo(events)
        self.cli("import", self.request, error="incomplete_live_recording")
        self.assertEqual(self.pointer.read_bytes(), before)

    def test_limits_cancellation_and_changed_source_during_staging(self):
        workspace = Workspace(self.ws, self.captures, self.product.parent, max_bytes=256 << 20)
        before = self.pointer.read_bytes()
        verify = live.verify

        def cancel(*args, **kwargs):
            self.assertTrue(workspace.call("cancel", {})["requested"])
            return verify(*args, **kwargs)

        def change(*args, **kwargs):
            receipt = verify(*args, **kwargs)
            (self.directory / "capture.pcapng").write_bytes(test_live.fixture(">"))
            return receipt

        source = int(self.receipt["source_bytes"])
        events = int(self.receipt["events_bytes"])
        for expected, context in (
            ("import_bytes", patch.object(repository, "MAX_BYTES", source - 1)),
            ("document_bytes", patch.object(repository, "MAX_DOC", events - 1)),
            ("import_cancelled", patch.object(live, "verify", cancel)),
            ("source_mismatch", patch.object(live, "verify", change)),
        ):
            with self.subTest(expected=expected):
                with context, self.assertRaises(Problem) as error:
                    workspace.call("import", self.request)
                self.assertEqual(error.exception.code, expected)
                self.assertEqual(self.pointer.read_bytes(), before)
                self.assertFalse(list((workspace.repo.path / "work").iterdir()))
                self.assertFalse(workspace.budget.reservations)

        (self.directory / "capture.pcapng").write_bytes(test_live.fixture())
        with (
            patch.object(repository, "MAX_BYTES", source),
            patch.object(repository, "MAX_DOC", events),
        ):
            self.assertTrue(workspace.call("import", self.request)["changed"])
