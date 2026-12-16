"""The selected generation remains readable across interrupted desktop migrations."""

import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock, patch

from scripts.history_fixtures import capture, frame
from tools.desktop import event_archive as archive
from tools.desktop import store
from tools.desktop.server import Manager
from tools.desktop.worker import run
from tools.evidence.common import InvalidEvidence


class ArchiveRecovery(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.ws = self.root / "workspace"
        self.job = self.ws / "runs" / ("a" * 32)
        self.job.mkdir(parents=True)
        self.source = self.root / "fixture.pcap"
        self.source.write_bytes(capture([frame(100, 2)] * 90))
        (self.job / "job.json").write_text(json.dumps(dict(source=self.source.name)))
        self.assertEqual(
            run(self.job, self.source, "container", disk_budget=8 << 20, timeout_seconds=10), 0
        )
        self.log = (self.job / "events.ndjson").read_bytes()
        self.old = self.job / archive.OLD
        self.new = self.job / archive.NEW
        self.marker = self.ws / ".owner.lock"

    def cli(self, *args):
        with patch.object(
            sys,
            "argv",
            [
                "event_archive",
                *args,
                "--job",
                self.job.name,
                "--workspace",
                str(self.ws),
                "--capture-root",
                str(self.root),
                "--disk-bytes",
                str(8 << 20),
            ],
        ):
            return archive.main()

    def exported(self, name, version):
        target = self.root / name
        seal = archive.export(self.job, self.source, target, max_bytes=len(self.log))
        self.assertEqual(seal["format"], "desktop.events." + version)
        self.assertEqual(target.read_bytes(), self.log)

    def test_completed_reads_verify_selected_projection_and_leave_no_sidecars(self):
        self.cli("backfill")
        self.cli("activate", "--revision", "0")
        before = {p.name: p.read_bytes() for p in self.job.iterdir()}
        self.assertEqual(self.cli("verify")["events"], 93)
        path = archive.current(self.job)
        self.assertEqual(len(store.query(path, {"kind": "packet.observed"})["rows"]), 90)
        self.assertEqual(store.overview(path)["kinds"]["packet.observed"], 90)
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.job.iterdir()})
        with closing(sqlite3.connect(path)) as writer:
            writer.execute("UPDATE events SET kind='other' WHERE seq='3'")
            writer.commit()
            with self.assertRaisesRegex(InvalidEvidence, "checkpoint"):
                store.query(path)
        with self.assertRaisesRegex(InvalidEvidence, "mismatch"):
            store.query(path, {"kind": "packet.observed"})

    def test_exit_after_worker_commit_recovers_provisional_prefix(self):
        folder = self.ws / "runs" / ("c" * 32)
        folder.mkdir()
        failpoint = """
import os, sys
from pathlib import Path
from tools.desktop import worker
from types import SimpleNamespace
worker.time = SimpleNamespace(monotonic=lambda: 100)
checkpoint = worker._checkpoint
def stop(db):
    if db.execute("SELECT count(*) FROM events").fetchone()[0] == 65:
        os._exit(73)
    checkpoint(db)
worker._checkpoint = stop
worker.run(Path(sys.argv[1]), Path(sys.argv[2]), "container", layout="compact",
           disk_budget=8 << 20, timeout_seconds=10)
"""
        child = subprocess.run(
            [sys.executable, "-B", "-c", failpoint, folder, self.source], timeout=20
        )
        self.assertEqual(child.returncode, 73)
        stale = (folder / "state.json").read_bytes()
        self.assertEqual(json.loads(stale)["events"], "1")
        self.assertGreater((folder / "events.sqlite-wal").stat().st_size, 0)
        manager = Manager(self.root, self.ws, disk_budget=16 << 20)
        self.addCleanup(manager.close)
        for expected in ("interrupted", "failed", "cancelled"):
            if expected != "interrupted":
                (folder / "state.json").write_bytes(stale)
                proc = Mock(returncode=73)
                manager.children[folder.name] = proc
                if expected == "cancelled":
                    proc.poll.return_value = None
                    proc.wait.side_effect = lambda timeout, child=proc: setattr(
                        child.poll, "return_value", 73
                    )
                    with patch("tools.desktop.server.os.killpg", create=True):
                        manager.cancel(folder.name)
            status = manager.status(folder.name)
            self.assertEqual(status["state"], expected)
            self.assertEqual(status["source_binding"], "provisional_prefix")
            self.assertEqual((status["events"], status["packets"]), ("65", "63"))
            log = (folder / "events.ndjson").read_bytes()
            self.assertEqual(int(status["committed_log_bytes"]), len(log))
            path = archive.current(folder)
            self.assertEqual(len(store.query(path)["rows"]), 65)
            self.assertEqual(store.overview(path)["kinds"]["packet.observed"], 63)
            self.assertTrue(store.packet_bytes(path, self.source, "63")["packet_hash_checked"])
            with self.assertRaisesRegex(ValueError, "not found"):
                store.detail(path, "66")
            manager.children.pop(folder.name, None)

    def test_rollback_uses_selector_digest_for_jobs_predating_layout_metadata(self):
        status = self.job / "state.json"
        old = json.loads(status.read_bytes())
        for key in ("layout", "database_sha256", "committed_log_bytes"):
            old.pop(key)
        status.write_text(json.dumps(old))
        self.cli("backfill")
        self.cli("activate", "--revision", "0")
        self.cli("rollback", "--revision", "1")
        reader = store.ArchiveReader()
        self.addCleanup(reader.close)
        target = store.ArchiveTarget(self.old, reader)
        self.assertEqual(len(store.query(target, {"kind": "packet.observed"})["rows"]), 90)
        status.write_text(json.dumps(dict(old, events="999")))
        with self.assertRaisesRegex(InvalidEvidence, "job mismatch"):
            store.overview(target)
        status.write_text(json.dumps(old))
        # A valid change to an unused table leaves the logical event chain intact.
        with closing(sqlite3.connect(self.old)) as db, db:
            db.execute("INSERT INTO meta VALUES('extra', '1')")
        with self.assertRaisesRegex(InvalidEvidence, "archive projection mismatch"):
            store.overview(target)

    def test_selected_log_survives_interruption_and_rollback(self):
        self.exported("original", "v1")
        self.assertEqual(self.cli("backfill", "--batches", "1")["state"], "paused")
        self.exported("paused", "v1")
        self.assertEqual(self.cli("backfill")["state"], "verified")
        self.exported("inactive", "v1")
        self.assertEqual(self.cli("activate", "--revision", "0")["active"], archive.NEW)
        self.exported("activated", "v2")
        self.assertEqual(self.cli("rollback", "--revision", "1")["active"], archive.OLD)
        self.new.write_bytes(b"corrupt inactive copy")
        self.exported("reverted", "v1")
        self.assertEqual(self.cli("verify")["format"], "desktop.events.v1")
        self.assertFalse(self.marker.exists())

    def test_reject_damage_before_resume_or_activation(self):
        self.cli("backfill", "--batches", "1")
        with closing(sqlite3.connect(self.new)) as db, db:
            db.execute("UPDATE events SET kind='changed' WHERE seq='2'")
        with self.assertRaisesRegex(InvalidEvidence, "resume projection"):
            self.cli("backfill")
        self.assertEqual(archive.current(self.job), self.old)
        self.exported("retained", "v1")

    def interrupted(self):
        failpoint = """
import os,sys
from pathlib import Path
from tools.desktop import event_archive as archive
archive._checkpoint = lambda db: os._exit(73)
archive.backfill(Path(sys.argv[1]), Path(sys.argv[2]), 2 << 20)
"""
        child = subprocess.run(
            [sys.executable, "-B", "-c", failpoint, self.job, self.source], timeout=20
        )
        self.assertEqual(child.returncode, 73)
        self.assertGreater((self.job / (archive.NEW + "-wal")).stat().st_size, 0)

    def test_exit_after_wal_commit_preserves_old_reader_and_resumes(self):
        self.interrupted()
        self.exported("before-recovery", "v1")
        self.assertEqual(self.cli("backfill")["state"], "verified")
        self.cli("activate", "--revision", "0")
        self.exported("recovered", "v2")

    def test_unplanned_checkpoint_revalidates_materialized_counts(self):
        self.interrupted()
        with closing(sqlite3.connect(self.new)) as db, db:
            db.execute("UPDATE counts SET total=total+1")
        with self.assertRaisesRegex(InvalidEvidence, "resume projection"):
            self.cli("backfill")
        self.exported("retained", "v1")

    def test_rollback_refuses_an_uncheckpointed_legacy_commit(self):
        self.cli("backfill")
        self.cli("activate", "--revision", "0")
        with closing(sqlite3.connect(self.old)) as writer:
            writer.execute("DELETE FROM event_packets")
            writer.commit()
            with self.assertRaisesRegex(InvalidEvidence, "legacy rollback identity"):
                self.cli("rollback", "--revision", "1")
        self.assertEqual(archive.current(self.job), self.new)

    def test_failed_verification_never_publishes_or_removes_someone_elses_marker(self):
        self.marker.write_text("owner")
        with self.assertRaises(FileExistsError):
            self.cli("verify")
        self.assertEqual(self.marker.read_text(), "owner")
        self.marker.unlink()
        with closing(sqlite3.connect(self.old)) as db, db:
            db.execute("UPDATE events SET status='candidate' WHERE seq='2'")
        target = self.root / "refused.ndjson"
        with self.assertRaisesRegex(InvalidEvidence, "legacy projection"):
            self.cli("export", "--out", str(target))
        self.assertFalse(target.exists())
        self.assertFalse(self.marker.exists())

    def test_failed_publication_keeps_prior_generation(self):
        self.cli("backfill")
        with patch.object(archive, "publish_state", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.cli("activate", "--revision", "0")
        self.assertEqual(archive.current(self.job), self.old)
        self.assertFalse(self.marker.exists())
        self.cli("activate", "--revision", "0")
        with closing(sqlite3.connect(self.old)) as db, db:
            db.execute("DELETE FROM event_packets")
        with self.assertRaisesRegex(InvalidEvidence, "legacy rollback identity"):
            self.cli("rollback", "--revision", "1")
        self.assertEqual(archive.current(self.job), self.new)
        self.exported("retained", "v2")

    def test_no_unbounded_zero_page_pragma_and_no_export_overwrite(self):
        with self.assertRaisesRegex(InvalidEvidence, "staging budget"):
            archive.backfill(self.job, self.source, 1)
        self.assertFalse(self.new.exists())
        target = self.root / "existing"
        target.write_bytes(b"retain")
        with self.assertRaises(FileExistsError):
            archive.export(self.job, self.source, target, max_bytes=len(self.log))
        self.assertEqual(target.read_bytes(), b"retain")
