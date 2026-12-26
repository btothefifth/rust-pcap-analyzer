"""Offline checks for the shared boundary. Real services run via scripts.qualify_shared."""

import io
import threading
import unittest
from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from scripts.local_services import IMAGES
from scripts.qualify_shared import wait_for_volume
from tools.desktop.investigation import retention, session_postgres
from tools.desktop.investigation.common import MAX_BYTES, Problem, canonical, digest
from tools.desktop.investigation.repository import file_hash
from tools.desktop.shared.application import SharedReader, inventory
from tools.desktop.shared.generations import (
    LEGACY_SCHEMA,
    SCHEMA,
    Generations,
    Pin,
    check_lineage,
    validate_inventory,
)
from tools.desktop.shared.objects import MAX_FILES, MAX_REQUESTS, Files, VersionedS3
from tools.desktop.shared.profile import ROOT, Profile, check_bundle
from tools.desktop.shared.state import State


class Shared(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.owner = State("never_display", digest("a"), digest("owner"))
        self.store = Files(self.owner.workspace, self.root)

    def test_binding_and_bundle(self):
        self.assertNotIn("never_display", repr(self.owner))
        pins = check_bundle(installed=False)
        self.assertEqual(pins["migrations"]["state"], file_hash(ROOT / "001.sql"))
        self.assertEqual(pins["migrations"]["sessions"], digest(session_postgres.DDL))
        self.assertEqual(pins["images"], IMAGES)
        base = Profile.load(ROOT / "shared.toml")
        other = Profile.load(ROOT / "filesystem.toml")
        self.assertEqual(base.sessions, other.sessions)
        self.assertNotEqual(base.evidence, other.evidence)
        bad = self.root / "invalid.toml"
        for edit in ('evidence = "latest"', 'evidence = "s3"\nendpoint = "other"'):
            bad.write_text((ROOT / "shared.toml").read_text().replace('evidence = "s3"', edit))
            with self.assertRaisesRegex(Problem, "unsupported_provider"):
                Profile.load(bad)
        with self.assertRaisesRegex(Problem, "provider_capability"):
            Generations(self.owner, object())
        with self.assertRaisesRegex(Problem, "source_quarantine"):
            Generations(replace(self.owner, workspace=digest("b")), self.store)

    def test_short_overlong_changed_and_escaped_objects_never_reused(self):
        ref = self.store.create(b"one")
        self.assertEqual(self.store.create(b"one"), ref)
        path = self.root / ref["key"]
        for body in (b"on", b"ones", b"One"):
            path.write_bytes(body)
            with self.assertRaisesRegex(Problem, "source_quarantine"):
                self.store.create(b"one")
            self.assertEqual(path.read_bytes(), body)
        path.unlink()
        path.symlink_to(self.root / "absent")
        with self.assertRaisesRegex(Problem, "path_outside_root"):
            self.store.read(ref)

    @patch("scripts.qualify_shared.time.sleep")
    def test_replacement_only_retries_transient_errors(self, sleep):
        store = Mock()
        transient = Problem("object_unavailable", "s3", "check_version", status=503)
        store.read.side_effect = [transient, b"verified"]
        self.assertEqual(wait_for_volume(store, [dict(bytes=1), dict(bytes=3)]), 1)
        sleep.assert_called_once_with(1)
        store.read.assert_called_with(dict(bytes=3))
        store.read.side_effect = Problem("source_quarantine", "s3", "restore")
        with self.assertRaisesRegex(Problem, "source_quarantine"):
            wait_for_volume(store, [dict(bytes=1)])
        sleep.assert_called_once_with(1)

    def test_ranges_are_batched_and_authenticated_before_slicing(self):
        ref = self.store.create(b"012345")
        self.assertEqual(self.store.ranges(ref, [(0, 2), (2, 2)]), [b"01", b"23"])
        self.assertEqual(self.store.metrics["range_fetched_bytes"], 6)
        self.assertEqual(self.store.metrics["range_returned_bytes"], 4)
        for spans in ([], [(-1, 1)], [(0, 7)], [(True, 1)], [(1, 0)], [(5, 1)] * 257):
            with self.assertRaisesRegex(Problem, "invalid_request"):
                self.store.ranges(ref, spans)
        for mutation in (dict(version="null"), dict(key=digest("x")), dict(bytes=MAX_BYTES + 1)):
            with self.assertRaisesRegex(Problem, "source_quarantine"):
                self.store.read(dict(ref, **mutation))
        (self.root / ref["key"]).write_bytes(b"01234X")
        with self.assertRaisesRegex(Problem, "source_quarantine"):
            self.store.ranges(ref, [(0, 2)])

    def test_full_generation_request_budget_includes_each_activation_pass(self):
        class BudgetOnly(VersionedS3):
            def _request(self, method, **kwargs):
                self.metrics["requests"] += 1
                return dict(Status="Enabled")

        store = BudgetOnly(self.owner.workspace, None, "bucket")
        for size in (1366, MAX_FILES):
            store.preflight(3 * size)
            store.preflight(4 * size)
        store.metrics["requests"] = MAX_REQUESTS - 3 * MAX_FILES
        store.preflight(3 * MAX_FILES)
        store.metrics["requests"] += 1
        with self.assertRaisesRegex(Problem, "service_work"):
            store.preflight(3 * MAX_FILES)

    def test_s3_requires_exact_version_even_for_identical_content(self):
        class Fake(VersionedS3):
            def _request(self, method, **kwargs):
                if method == "get_bucket_versioning":
                    return dict(Status="Enabled")
                if method == "put_object":
                    self.put = kwargs
                    return dict(VersionId="v1", ETag="validator")
                self.get = kwargs
                return dict(
                    VersionId=self.version,
                    ETag="validator",
                    ContentLength=3,
                    Body=io.BytesIO(b"raw"),
                )

        store = Fake(self.owner.workspace, None, "bucket")
        store.version = "v1"
        ref = store.create(b"raw")
        self.assertEqual(store.put["IfNoneMatch"], "*")
        self.assertEqual(store.get, dict(Key=ref["key"], VersionId="v1", IfMatch="validator"))
        store.version = "v2"
        with self.assertRaisesRegex(Problem, "source_quarantine"):
            store.read(ref)

    def test_generation_rejects_lost_rows_stale_seal_and_changed_inventory(self):
        ref = self.store.create(b"one")
        row = dict(path="current", bytes=3, sha256=ref["sha256"])
        doc = dict(
            schema=SCHEMA,
            retention_chain=[],
            snapshot=digest("pin"),
            native_manifest=digest("native"),
            files=[row],
            native_revision=1,
            snapshot_bindings={digest("pin"): digest("inputs")},
        )
        key = digest("generation")
        pin = Pin(1, key, doc, [ref], digest([key, doc, [ref]]))
        pin.validate()
        for changed in (
            replace(pin, objects=[]),
            replace(pin, seal=digest("old")),
            replace(pin, inventory=dict(doc, files=[row, row])),
            replace(pin, objects=[dict(ref, version="old")]),
        ):
            with self.assertRaisesRegex(Problem, "source_quarantine"):
                changed.validate()
        service = Generations(self.owner, self.store)
        cancelled = threading.Event()
        cancelled.set()
        with self.assertRaisesRegex(Problem, "import_cancelled"):
            service.audit(pin, cancelled)

    def test_newer_manifest_must_retain_prior_bindings_and_receipts(self):
        receipt = dict(path="work/one/receipt.json", bytes=5, sha256=digest("prior"))
        old = dict(
            schema=SCHEMA,
            retention_chain=[],
            native_manifest=digest("one"),
            native_revision=1,
            files=[receipt],
            snapshot_bindings={digest("pin"): digest("inputs")},
        )
        new = dict(old, native_manifest=digest("two"), native_revision=2)
        check_lineage(old, new)
        for changed in (
            dict(new, files=[]),
            dict(new, files=[dict(receipt, sha256=digest("changed"))]),
            dict(new, snapshot_bindings={}),
            dict(new, native_revision=1),
        ):
            with self.assertRaisesRegex(Problem, "revision_conflict"):
                check_lineage(old, changed)

    def test_revocation_fences_cached_and_inflight_reads(self):
        state, ws = Mock(), Mock()
        ws.repo.load.return_value = dict(snapshots={})
        reader = SharedReader(state, ws, None)
        denied = Problem("access_denied", "workspace", "check_membership")
        state.authorize.side_effect = [None, denied, denied]
        with self.assertRaisesRegex(Problem, "access_denied"):
            reader.call("graph-query", {})
        with self.assertRaisesRegex(Problem, "access_denied"):
            reader.call("case-export", {})
        ws.call.assert_called_once_with("graph-query", {})
        state.authorize.assert_called_with("editor")
        with self.assertRaisesRegex(Problem, "invalid_operation"):
            reader.call("import", {})
        state.authorize.side_effect = None
        reader.call("session-parts", {})
        reader.call("session-packets", {})
        state.authorize.assert_called_with("reader")


class RetentionLineage(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.head = self.root / "retention-head"
        (self.root / "current").write_bytes(b"current")
        self.ws = Mock()
        self.ws.repo.path = self.root
        self.ws.native.paths = {}
        self.ws.native.flag = threading.Event()
        snapshot = digest("snapshot")
        self.ws.repo.load.return_value = dict(
            inputs={}, snapshots={snapshot: {}}, current_snapshot=snapshot, revision=1
        )
        self.ws.repo.open_snapshot.return_value = {}, {}
        self.ws.repo.unfinished.return_value = []
        self.first = retention.pin(self.root, digest("A"), [])
        self.initial = inventory(self.ws)
        self.saved = self.head.read_bytes()
        self.second = retention.pin(self.root, digest("B"), [])
        self.committed = inventory(self.ws)

    def test_the_rest_of_an_unfinished_import_is_not_published(self):
        partial = self.root / "work" / ("c" * 64)
        partial.mkdir(parents=True)
        (partial / "1.pcap").write_bytes(b"partial")
        self.ws.repo.unfinished.return_value = [partial]
        self.assertEqual(inventory(self.ws), self.committed)

    def register(self, prior, candidate, expected=2):
        db = Mock()
        state = Mock(workspace=digest("workspace"))
        state.transaction.return_value = nullcontext(db)
        db.execute.return_value.fetchone.return_value = (
            2,
            digest(prior),
            1,
            canonical(prior).decode(),
        )
        service = Generations(state, Files(state.workspace, self.root))
        return service.register(candidate, expected, parent=1)

    def test_append_release_and_retry(self):
        self.assertEqual(self.committed["retention_chain"], [self.first, self.second])
        self.assertEqual(self.register(self.initial, self.committed), 3)
        self.assertEqual(self.register(self.committed, inventory(self.ws), expected=1), 2)
        released = retention.release(self.root, self.second)
        after = inventory(self.ws)
        self.assertEqual(self.register(self.committed, after), 3)
        self.assertEqual(self.register(self.initial, after), 3)
        self.assertEqual(retention.release(self.root, self.second), released)
        self.assertEqual(self.register(after, inventory(self.ws)), 2)

    def test_previous_version_pointer_is_checked_when_upgrading(self):
        legacy = inventory(self.ws, schema=LEGACY_SCHEMA)
        self.assertNotIn("retention_chain", legacy)
        retention.release(self.root, self.first)
        self.assertEqual(self.register(legacy, inventory(self.ws)), 3)
        self.head.write_bytes(self.saved)
        with self.assertRaisesRegex(Problem, "revision_conflict"):
            self.register(legacy, inventory(self.ws))

    def test_inventory_binds_the_chain_to_records_and_pointer(self):
        for chain in (None, [], [self.first], [digest("absent"), self.second], [self.second] * 2):
            with self.assertRaisesRegex(Problem, "source_quarantine"):
                validate_inventory(dict(self.committed, retention_chain=chain))

    def test_rewind_with_both_records_retained(self):
        self.head.write_bytes(self.saved)
        self.assertTrue((self.root / "retention" / self.second).is_file())
        with self.assertRaisesRegex(Problem, "revision_conflict"):
            self.register(self.committed, inventory(self.ws))

    def test_longer_fork_with_all_records_retained(self):
        self.head.write_bytes(self.saved)
        retention.pin(self.root, digest("C"), [])
        retention.pin(self.root, digest("D"), [])
        with self.assertRaisesRegex(Problem, "revision_conflict"):
            self.register(self.committed, inventory(self.ws))

    def test_rollback_can_reuse_a_publication_only_until_the_journal_advances(self):
        db = Mock()
        state = Mock(workspace=digest("workspace"))
        state.transaction.return_value = nullcontext(db)
        store = Files(state.workspace, self.enterContext(TemporaryDirectory()))
        service = Generations(state, store)
        key = digest("prior provider")
        refs = [store.create((self.root / r["path"]).read_bytes()) for r in self.committed["files"]]
        seal = digest([key, self.committed, refs])
        pin = Pin(0, key, self.committed, refs, seal)
        flag = threading.Event()
        with (
            patch.object(service, "pin", return_value=pin),
            patch.object(service, "_load", return_value=(self.committed, refs, 0, 2, seal)),
        ):
            db.execute.return_value.fetchone.side_effect = [
                (2, 2, digest(self.committed)),
                (digest("current provider"),),
                (key,),
            ]
            self.assertEqual(service.activate(key, 2, flag, rollback=True), 3)
            retention.release(self.root, self.first)
            db.execute.return_value.fetchone.side_effect = [
                (4, 3, digest(inventory(self.ws))),
                (digest("current provider"),),
            ]
            with self.assertRaisesRegex(Problem, "revision_conflict"):
                service.activate(key, 4, flag, rollback=True)
